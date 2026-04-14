"""
Flow Builder v2
════════════════
Reconstructs TCP/UDP sessions from raw packets.

Improvements vs v1:
  - Direction is preserved: src/dst always reflect the connection initiator
    (the side that sent the first SYN for TCP, or first packet for UDP)
  - session_count tracks how many sub-sessions exist within the same flow
    (multiple SYNs on the same 5-tuple = repeated auth attempts)
  - flags_seen records TCP flag counters per flow (SYN/SYN-ACK/ACK/RST/FIN)
    enabling the anomaly engine to compute rst_ratio for brute-force detection
  - service_name added from a port→service lookup table
"""
from __future__ import annotations

from collections import defaultdict
from scapy.all import IP, TCP, UDP

# Port → service name lookup (same table as detection_engine)
_SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


def _service_name(port: int) -> str:
    return _SERVICE_NAMES.get(port, "")


def build_flows(packets) -> list:
    """
    Reconstruct TCP/UDP flows from a packet list.

    Returns a list of flow dicts, each containing:
      src_ip, dst_ip, src_port, dst_port, protocol,
      packet_count, bytes_transferred,
      start_time, end_time, duration_seconds,
      session_count,          — number of SYN-initiated sub-sessions
      flags_seen,             — {SYN, SYN_ACK, ACK, RST, FIN} counts
      service_name            — human-readable service (SSH, HTTP, …)
    """
    # key  → (initiator_src, initiator_dst, initiator_sport, initiator_dport)
    _flow_direction:  dict[tuple, tuple] = {}
    _flow_data:       dict[tuple, dict]  = defaultdict(lambda: {
        "packet_count":      0,
        "bytes_transferred": 0,
        "start_time":        None,
        "end_time":          None,
        "session_count":     0,
        "flags_seen":        {"SYN": 0, "SYN_ACK": 0, "ACK": 0, "RST": 0, "FIN": 0},
    })

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue

        proto  = None
        sport  = 0
        dport  = 0

        if pkt.haslayer(TCP):
            proto = "TCP"
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            proto = "UDP"
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
        else:
            continue

        src = pkt[IP].src
        dst = pkt[IP].dst
        ts  = float(pkt.time)

        # ── Canonical bidirectional key (for grouping both directions) ─────
        a = (src, sport)
        b = (dst, dport)
        key = (min(a, b), max(a, b), proto)

        flow = _flow_data[key]

        # ── Record initiating direction on first-seen ───────────────────────
        if key not in _flow_direction:
            _flow_direction[key] = (src, dst, sport, dport)
            flow["start_time"]   = ts

        # ── Packet stats ───────────────────────────────────────────────────
        flow["packet_count"]      += 1
        flow["bytes_transferred"] += len(pkt)
        flow["end_time"]           = ts

        # ── TCP flag tracking ──────────────────────────────────────────────
        if proto == "TCP":
            flags = int(pkt[TCP].flags)
            if flags == 0x02:               # SYN
                flow["flags_seen"]["SYN"]     += 1
                flow["session_count"]         += 1   # each SYN = new attempt
            if flags == 0x12:               # SYN-ACK
                flow["flags_seen"]["SYN_ACK"] += 1
            if flags & 0x10 and flags != 0x12:  # ACK (not SYN-ACK)
                flow["flags_seen"]["ACK"]     += 1
            if flags & 0x04:                # RST
                flow["flags_seen"]["RST"]     += 1
            if flags & 0x01:                # FIN
                flow["flags_seen"]["FIN"]     += 1

    # ── Assemble result list ───────────────────────────────────────────────
    result = []
    for key, flow in _flow_data.items():
        if flow["start_time"] is None:
            continue

        init_src, init_dst, init_sport, init_dport = _flow_direction.get(
            key, ("", "", 0, 0)
        )
        duration = round(flow["end_time"] - flow["start_time"], 4)

        result.append({
            "src_ip":            init_src,
            "dst_ip":            init_dst,
            "src_port":          init_sport,
            "dst_port":          init_dport,
            "protocol":          key[2],
            "packet_count":      flow["packet_count"],
            "bytes_transferred": flow["bytes_transferred"],
            "start_time":        flow["start_time"],
            "end_time":          flow["end_time"],
            "duration_seconds":  duration,
            "session_count":     max(flow["session_count"], 1),
            "flags_seen":        flow["flags_seen"],
            "service_name":      _service_name(init_dport),
        })

    return result
