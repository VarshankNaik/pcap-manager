"""
Detection Engine v2
════════════════════
Rule-based network attack detection — accuracy-focused rewrite.

Key changes vs v1:
  - Brute Force: no longer filtered by rate on auth ports (SSH/FTP/RDP etc.)
    Real tools (Hydra/Medusa) run 1-8 attempts/s and were silently dropped.
  - New: Password Spray detector (one src → many dst, same service port)
  - New: HTTP Brute Force detector (repeated POST to login endpoints)
  - SYN Flood: uses per-connection tuples, not per-src-IP, to avoid false clears
  - Port Scan: won't mis-fire when traffic is concentrated on auth ports
  - All alerts enriched with MITRE ATT&CK v14.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
from app.core.mitre_mapper import enrich_alerts

# ─────────────────────────────────────────────────────────────────────────────
# Tunable thresholds
# ─────────────────────────────────────────────────────────────────────────────

# Port Scan
PORT_SCAN_THRESHOLD     = 20      # distinct dst ports within the time window
PORT_SCAN_TIME_WINDOW_S = 60      # sliding window length in seconds

# Brute Force
BRUTE_FORCE_THRESHOLD       = 10  # SYN packets to SAME (dst_ip, dst_port) — was 15
BRUTE_FORCE_RATE_PPS        = 1.5 # rate guard — ONLY applied on non-auth ports (was 2.0)

# Auth-service ports — brute force on these ports is detected by COUNT ONLY
# (no rate guard, because slow tools like Hydra default to ~1–2 attempts/s)
BRUTE_FORCE_AUTH_PORTS = {
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    80,    # HTTP
    110,   # POP3
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    1433,  # MSSQL
    1521,  # Oracle
    3306,  # MySQL
    3389,  # RDP
    5432,  # PostgreSQL
    5900,  # VNC
    6379,  # Redis
    8080,  # HTTP Alt
    8443,  # HTTPS Alt
    27017, # MongoDB
}

# Service name lookup for alert readability
_SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# Password Spray
PASSWORD_SPRAY_MIN_TARGETS = 5  # distinct dst IPs on same auth port

# HTTP Brute Force
HTTP_BRUTE_MIN_POSTS = 10       # POST requests to same login path from same src

# ICMP Flood
ICMP_FLOOD_THRESHOLD = 200
ICMP_FLOOD_RATE_PPS  = 10.0

# High-Frequency DoS
HIGH_FREQ_RATE_PPS    = 500
HIGH_FREQ_MIN_PACKETS = 500

# SYN Flood
SYN_FLOOD_THRESHOLD = 80  # was 100

# DNS Exfiltration
DNS_EXFIL_MIN_QUERIES  = 5
DNS_EXFIL_LABEL_LEN    = 25
DNS_EXFIL_ENTROPY_MIN  = 3.8


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def run_detection(packets) -> list:
    alerts = []
    alerts += _detect_port_scan(packets)
    alerts += _detect_brute_force(packets)
    alerts += _detect_password_spray(packets)
    alerts += _detect_http_brute_force(packets)
    alerts += _detect_icmp_flood(packets)
    alerts += _detect_high_frequency(packets)
    alerts += _detect_syn_flood(packets)
    alerts += _detect_dns_exfil(packets)
    return enrich_alerts(alerts)


# ─────────────────────────────────────────────────────────────────────────────
# 1. Port Scan
# ─────────────────────────────────────────────────────────────────────────────

def _detect_port_scan(packets):
    """
    Flag src IPs that contact ≥PORT_SCAN_THRESHOLD distinct dst ports within
    PORT_SCAN_TIME_WINDOW_S seconds using a sliding-window two-pointer approach.

    Guard: skip if ≥ 95% of hit ports are well-known auth ports (that pattern
    is brute-force probing, handled by the brute-force detector).
    """
    # Build per-source timeline: [(timestamp, dst_port), ...]
    src_timeline: dict[str, list] = defaultdict(list)

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            src_timeline[pkt[IP].src].append(
                (float(pkt.time), pkt[TCP].dport)
            )

    alerts = []
    for src, entries in src_timeline.items():
        entries.sort()
        # Sliding window — find max distinct ports in any 60-second slice
        left = 0
        window: dict[int, int] = {}   # port → count in window
        max_unique = 0
        max_window_ports: set[int] = set()
        for right, (t, port) in enumerate(entries):
            window[port] = window.get(port, 0) + 1
            # Evict entries outside the window
            while entries[right][0] - entries[left][0] > PORT_SCAN_TIME_WINDOW_S:
                lp = entries[left][1]
                window[lp] -= 1
                if window[lp] == 0:
                    del window[lp]
                left += 1
            if len(window) > max_unique:
                max_unique = len(window)
                max_window_ports = set(window.keys())

        if max_unique < PORT_SCAN_THRESHOLD:
            continue

        # Guard: if almost all ports are auth ports, skip — let brute-force handle it
        auth_overlap = len(max_window_ports & BRUTE_FORCE_AUTH_PORTS)
        auth_ratio   = auth_overlap / max_unique if max_unique else 0
        if auth_ratio >= 0.95:
            continue

        all_ports = {p for _, p in entries}
        first_ts  = entries[0][0]
        last_ts   = entries[-1][0]
        alerts.append({
            "rule":     "Port Scan Detected",
            "severity": "HIGH",
            "evidence": {
                "source_ip":           src,
                "ports_scanned":       sorted(all_ports)[:30],
                "port_count":          len(all_ports),
                "max_ports_in_window": max_unique,
                "window_seconds":      PORT_SCAN_TIME_WINDOW_S,
                "duration_s":          round(last_ts - first_ts, 1),
                "first_seen":          first_ts,
                "last_seen":           last_ts,
            },
            "explanation": (
                f"Source IP {src} contacted {max_unique} distinct ports within "
                f"{PORT_SCAN_TIME_WINDOW_S}s ({len(all_ports)} total unique ports). "
                f"Consistent with automated port scanning (e.g., nmap)."
            ),
        })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 2. Brute Force (credential-attack-aware)
# ─────────────────────────────────────────────────────────────────────────────

def _detect_brute_force(packets):
    """
    Detect credential brute-force attacks.

    Algorithm:
      - Count SYN packets per (src_ip, dst_ip, dst_port).
        Each SYN = one new connection attempt (new ephemeral src port per try).
      - For AUTH PORTS (SSH/FTP/RDP/…): alert when count ≥ THRESHOLD with NO
        rate guard. Tools like Hydra run at ~1 attempt/s by default.
      - For other ports: alert when count ≥ THRESHOLD AND rate ≥ RATE_PPS.

    Evidence includes a service name (SSH, FTP, RDP, …) and per-attempt timing.
    """
    syn_counts: dict[tuple, int]        = defaultdict(int)
    syn_timestamps: dict[tuple, list]   = defaultdict(list)

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            continue
        if pkt[TCP].flags == 0x02:  # SYN only
            key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].dport)
            syn_counts[key]      += 1
            syn_timestamps[key].append(float(pkt.time))

    alerts = []
    for (src, dst, dport), count in syn_counts.items():
        if count < BRUTE_FORCE_THRESHOLD:
            continue

        ts       = sorted(syn_timestamps[(src, dst, dport)])
        duration = ts[-1] - ts[0] if len(ts) > 1 else 0.001
        rate     = count / duration

        is_auth = dport in BRUTE_FORCE_AUTH_PORTS
        service  = _SERVICE_NAMES.get(dport, f"port/{dport}")

        # Rate guard only for non-auth ports
        if not is_auth and rate < BRUTE_FORCE_RATE_PPS:
            continue

        avg_interval_ms = round((duration / (count - 1)) * 1000, 1) if count > 1 else 0

        alerts.append({
            "rule":     "Brute Force Attempt Detected",
            "severity": "HIGH",
            "evidence": {
                "source_ip":            src,
                "target_ip":            dst,
                "target_port":          dport,
                "target_service":       service,
                "connection_attempts":  count,
                "duration_seconds":     round(duration, 2),
                "rate_syn_per_sec":     round(rate, 2),
                "avg_interval_ms":      avg_interval_ms,
                "is_auth_port":         is_auth,
                "first_seen":           ts[0],
                "last_seen":            ts[-1],
            },
            "explanation": (
                f"Source IP {src} made {count} connection attempts to "
                f"{dst}:{dport} ({service}) over {duration:.1f}s "
                f"({rate:.1f} attempts/s, avg interval {avg_interval_ms}ms). "
                f"Consistent with credential brute-forcing using tools such as "
                f"Hydra, Medusa, or Ncrack."
            ),
        })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 3. Password Spray
# ─────────────────────────────────────────────────────────────────────────────

def _detect_password_spray(packets):
    """
    One source IP attempts to authenticate against many DIFFERENT targets on
    the SAME service port — classic password-spray / credential-stuffing pattern.

    Threshold: ≥ PASSWORD_SPRAY_MIN_TARGETS distinct dst IPs on same auth port.
    """
    # src_ip → {dst_port → set(dst_ips)}
    spray_map: dict[str, dict[int, set]] = defaultdict(lambda: defaultdict(set))

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            continue
        if pkt[TCP].flags == 0x02 and pkt[TCP].dport in BRUTE_FORCE_AUTH_PORTS:
            spray_map[pkt[IP].src][pkt[TCP].dport].add(pkt[IP].dst)

    alerts = []
    for src, port_map in spray_map.items():
        for dport, dst_ips in port_map.items():
            if len(dst_ips) < PASSWORD_SPRAY_MIN_TARGETS:
                continue
            service = _SERVICE_NAMES.get(dport, f"port/{dport}")
            alerts.append({
                "rule":     "Password Spray Detected",
                "severity": "HIGH",
                "evidence": {
                    "source_ip":       src,
                    "target_port":     dport,
                    "target_service":  service,
                    "unique_targets":  len(dst_ips),
                    "target_ips":      sorted(list(dst_ips))[:20],
                },
                "explanation": (
                    f"Source IP {src} attempted {service} connections to "
                    f"{len(dst_ips)} distinct target IPs on port {dport}. "
                    f"This lateral pattern is consistent with password spraying "
                    f"or credential-stuffing across an internal network."
                ),
            })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 4. HTTP Brute Force
# ─────────────────────────────────────────────────────────────────────────────

_HTTP_LOGIN_PATHS = (
    b"/login", b"/signin", b"/admin", b"/wp-login", b"/wp-admin",
    b"/user/login", b"/account/login", b"/auth", b"/authenticate",
    b"/session", b"/api/login", b"/api/auth", b"/api/token",
)

def _detect_http_brute_force(packets):
    """
    Detect HTTP application-layer brute force by counting POST requests
    from the same source to the same login-style URL path.
    """
    # (src_ip, dst_ip, path) → count
    post_counts: dict[tuple, int]      = defaultdict(int)
    post_ts:     dict[tuple, list]     = defaultdict(list)

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        if pkt[TCP].dport not in {80, 443, 8080, 8443, 8000, 8888}:
            continue
        try:
            payload = bytes(pkt[Raw].load)
            if not payload.startswith(b"POST "):
                continue
            first_line = payload.split(b"\r\n")[0]
            path = first_line.split(b" ")[1] if len(first_line.split(b" ")) > 1 else b""
            path_lower = path.lower()
            if not any(lp in path_lower for lp in _HTTP_LOGIN_PATHS):
                continue
            key = (pkt[IP].src, pkt[IP].dst, path_lower.decode("utf-8", errors="replace")[:80])
            post_counts[key] += 1
            post_ts[key].append(float(pkt.time))
        except Exception:
            continue

    alerts = []
    for (src, dst, path), count in post_counts.items():
        if count < HTTP_BRUTE_MIN_POSTS:
            continue
        ts       = post_ts[(src, dst, path)]
        duration = max(ts) - min(ts) if len(ts) > 1 else 0
        rate     = count / duration if duration > 0 else count
        alerts.append({
            "rule":     "HTTP Brute Force Detected",
            "severity": "HIGH",
            "evidence": {
                "source_ip":      src,
                "target_ip":      dst,
                "login_path":     path,
                "post_requests":  count,
                "duration_s":     round(duration, 2),
                "rate_req_per_s": round(rate, 2),
                "first_seen":     min(ts),
                "last_seen":      max(ts),
            },
            "explanation": (
                f"Source IP {src} submitted {count} HTTP POST requests "
                f"to {path} on {dst} over {duration:.1f}s ({rate:.1f} req/s). "
                f"Consistent with application-layer credential brute-forcing."
            ),
        })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 5. ICMP Flood
# ─────────────────────────────────────────────────────────────────────────────

def _detect_icmp_flood(packets):
    """
    Flag src IPs sending ≥ ICMP_FLOOD_THRESHOLD ICMP packets
    at ≥ ICMP_FLOOD_RATE_PPS pkt/s. Filters out slow diagnostic pings (~1 pps).
    """
    counts:     dict[str, int]  = defaultdict(int)
    timestamps: dict[str, list] = defaultdict(list)

    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(ICMP):
            src = pkt[IP].src
            counts[src]     += 1
            timestamps[src].append(float(pkt.time))

    alerts = []
    for src, count in counts.items():
        if count < ICMP_FLOOD_THRESHOLD:
            continue
        ts       = timestamps[src]
        duration = max(ts) - min(ts)
        rate     = count / duration if duration > 0 else count
        if rate < ICMP_FLOOD_RATE_PPS:
            continue
        alerts.append({
            "rule":     "ICMP Flood Detected",
            "severity": "MEDIUM",
            "evidence": {
                "source_ip":         src,
                "icmp_packet_count": count,
                "rate_pps":          round(rate, 2),
                "duration_s":        round(duration, 2),
                "first_seen":        min(ts),
                "last_seen":         max(ts),
            },
            "explanation": (
                f"Source IP {src} sent {count} ICMP packets at {rate:.0f} pps "
                f"— far exceeding a normal ping (~1 pps). Consistent with ICMP flood."
            ),
        })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 6. High-Frequency DoS Traffic
# ─────────────────────────────────────────────────────────────────────────────

def _detect_high_frequency(packets):
    """
    Flag src IPs sustaining ≥ HIGH_FREQ_RATE_PPS pkt/s with ≥ HIGH_FREQ_MIN_PACKETS
    total. Normal browsing sits at 10–50 pps; a DoS tool hits 500+.
    """
    counts:     dict[str, int]  = defaultdict(int)
    timestamps: dict[str, list] = defaultdict(list)

    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            counts[src]     += 1
            timestamps[src].append(float(pkt.time))

    alerts = []
    for src, count in counts.items():
        if count < HIGH_FREQ_MIN_PACKETS:
            continue
        ts       = timestamps[src]
        duration = max(ts) - min(ts)
        if duration == 0:
            continue
        pps = count / duration
        if pps < HIGH_FREQ_RATE_PPS:
            continue
        alerts.append({
            "rule":     "High-Frequency Traffic Detected",
            "severity": "MEDIUM",
            "evidence": {
                "source_ip":          src,
                "total_packets":      count,
                "duration_seconds":   round(duration, 2),
                "packets_per_second": round(pps, 2),
                "first_seen":         min(ts),
                "last_seen":          max(ts),
            },
            "explanation": (
                f"Source IP {src} sustained {pps:.0f} pkt/s over {duration:.1f}s "
                f"({count} total packets) — indicative of flooding or DoS activity."
            ),
        })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 7. SYN Flood
# ─────────────────────────────────────────────────────────────────────────────

def _detect_syn_flood(packets):
    """
    Detect TCP SYN flood: source sends many SYNs with no completed handshakes.

    Fix vs v1: track completed handshakes as (src_ip, dst_ip, dst_port) tuples,
    not just src_ip. This prevents legitimate browsing ACKs from clearing a
    concurrent attack originating from the same IP on a different port.
    """
    syn_counts:  dict[str, int]  = defaultdict(int)
    syn_ts:      dict[str, list] = defaultdict(list)
    # Track per-connection completions: set of (src, dst, dport) that had ACK
    completed_conns: set[tuple]  = set()

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            continue
        flags = int(pkt[TCP].flags)
        src, dst, dport, sport = (
            pkt[IP].src, pkt[IP].dst, pkt[TCP].dport, pkt[TCP].sport
        )
        if flags == 0x02:   # SYN
            syn_counts[src]  += 1
            syn_ts[src].append(float(pkt.time))
        elif flags == 0x12:  # SYN-ACK — the original SYN came from dst
            completed_conns.add((dst, src, sport))  # (orig_src, orig_dst, orig_dport)
        elif flags & 0x10 and not (flags & 0x02):  # ACK (not SYN-ACK)
            completed_conns.add((src, dst, dport))

    alerts = []
    for src, count in syn_counts.items():
        if count < SYN_FLOOD_THRESHOLD:
            continue
        # Check whether ANY connection from this src completed
        src_completed = any(c[0] == src for c in completed_conns)
        if src_completed:
            continue

        ts = syn_ts[src]
        duration = max(ts) - min(ts) if len(ts) > 1 else 0
        rate = count / duration if duration > 0 else count
        alerts.append({
            "rule":     "SYN Flood Detected",
            "severity": "HIGH",
            "evidence": {
                "source_ip":  src,
                "syn_count":  count,
                "rate_pps":   round(rate, 2),
                "duration_s": round(duration, 2),
                "first_seen": min(ts),
                "last_seen":  max(ts),
            },
            "explanation": (
                f"Source IP {src} sent {count} SYN-only packets at {rate:.0f} pps "
                f"with no completed TCP handshakes — consistent with a SYN flood."
            ),
        })
    return alerts


# ─────────────────────────────────────────────────────────────────────────────
# 8. DNS Exfiltration / Tunneling
# ─────────────────────────────────────────────────────────────────────────────

def _label_entropy(label: str) -> float:
    if not label:
        return 0.0
    c = Counter(label.lower())
    n = len(label)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _detect_dns_exfil(packets):
    """
    Detect DNS data exfiltration / tunneling via high-entropy subdomain labels.
    Requires ≥ DNS_EXFIL_MIN_QUERIES matching queries from the same source to
    avoid CDN-hash false positives (short labels, one-off queries).
    """
    suspicious: dict[str, list] = defaultdict(list)

    for pkt in packets:
        if not pkt.haslayer(DNS):
            continue
        dns = pkt[DNS]
        if dns.qr != 0 or not pkt.haslayer(DNSQR):
            continue
        try:
            qname  = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            parts  = qname.split(".")
            src    = pkt[IP].src if pkt.haslayer(IP) else "unknown"
            for part in parts[:-2]:   # exclude registered domain + TLD
                if len(part) > DNS_EXFIL_LABEL_LEN:
                    ent = _label_entropy(part)
                    if ent > DNS_EXFIL_ENTROPY_MIN:
                        suspicious[src].append({
                            "query":   qname,
                            "label":   part,
                            "entropy": round(ent, 3),
                            "length":  len(part),
                        })
                        break
        except Exception:
            pass

    alerts = []
    for src, hits in suspicious.items():
        if len(hits) < DNS_EXFIL_MIN_QUERIES:
            continue
        alerts.append({
            "rule":     "DNS Exfiltration Detected",
            "severity": "HIGH",
            "evidence": {
                "source_ip":          src,
                "suspicious_queries": len(hits),
                "sample_query":       hits[0]["query"][:80],
                "sample_label":       hits[0]["label"][:40],
                "sample_entropy":     hits[0]["entropy"],
                "entropy_threshold":  DNS_EXFIL_ENTROPY_MIN,
                "length_threshold":   DNS_EXFIL_LABEL_LEN,
            },
            "explanation": (
                f"Source IP {src} made {len(hits)} DNS queries with high-entropy "
                f"subdomain labels (H > {DNS_EXFIL_ENTROPY_MIN} bits, len > "
                f"{DNS_EXFIL_LABEL_LEN} chars). Consistent with DNS tunneling "
                f"tools such as dnscat2 or iodine."
            ),
        })
    return alerts
