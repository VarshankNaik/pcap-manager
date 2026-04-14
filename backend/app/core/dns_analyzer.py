"""
DNS Analyzer
═════════════
Extracts DNS queries and responses from packet data.
Enhanced with:
  - Shannon entropy scoring on subdomain labels (DGA detection)
  - Suspicious domain flagging (DNS tunneling heuristics)

Academic reference:
  Shannon, C.E. (1948). "A Mathematical Theory of Communication."
  Bell System Technical Journal, 27(3), 379-423.
"""
import logging
import math
from collections import Counter
from scapy.all import IP, UDP, TCP, DNS, DNSQR, DNSRR

log = logging.getLogger(__name__)

SUSPICIOUS_PATTERNS = [
    "tunnel", "dnscat", "iodine", "dns2tcp",
    ".tk", ".pw", ".cc", ".xyz",
]


def compute_label_entropy(label: str) -> float:
    """
    Compute Shannon entropy of a DNS subdomain label.
    High entropy (>3.5 bits) in long labels indicates DGA or DNS tunneling.
    """
    if not label:
        return 0.0
    c = Counter(label.lower())
    n = len(label)
    return round(-sum((v/n) * math.log2(v/n) for v in c.values()), 4)


def analyze_dns(packets) -> dict:
    queries    = []
    responses  = []
    qname_counts = Counter()
    qtype_counts = Counter()

    for pkt in packets:
        try:
            if not pkt.haslayer(DNS):
                continue

            dns = pkt[DNS]
            src = pkt[IP].src if pkt.haslayer(IP) else "unknown"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "unknown"
            ts  = float(pkt.time)

            # Queries (QR == 0)
            if dns.qr == 0 and dns.qdcount > 0:
                try:
                    qname = dns[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                    qtype = _qtype_str(dns[DNSQR].qtype)
                    qname_counts[qname] += 1
                    qtype_counts[qtype] += 1

                    # Per-label entropy for DGA detection
                    parts = qname.split(".")
                    subdomains = parts[:-2] if len(parts) > 2 else []
                    max_label_entropy = max(
                        (compute_label_entropy(p) for p in subdomains if len(p) > 4),
                        default=0.0
                    )
                    susp = _is_suspicious(qname, max_label_entropy)
                    queries.append({
                        "timestamp":     ts,
                        "src":           src,
                        "dst":           dst,
                        "query":         qname,
                        "type":          qtype,
                        "label_entropy": round(max_label_entropy, 4),
                        "suspicious":    susp,
                    })
                except Exception as e:
                    log.debug("DNS query parse error: %s", e)

            # Responses (QR == 1)
            elif dns.qr == 1:
                try:
                    answers = []
                    for i in range(dns.ancount):
                        rr = dns.an
                        for _ in range(i):
                            rr = rr.payload
                        if hasattr(rr, "rdata"):
                            answers.append(str(rr.rdata))
                    qname = (dns[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                             if dns.qdcount > 0 else "")
                    responses.append({
                        "timestamp": ts,
                        "src":       src,
                        "dst":       dst,
                        "query":     qname,
                        "answers":   answers,
                        "rcode":     dns.rcode,
                    })
                except Exception as e:
                    log.debug("DNS response parse error: %s", e)

        except Exception as e:
            log.debug("DNS packet processing error: %s", e)

    suspicious = [q for q in queries if q["suspicious"]]

    log.info("DNS analysis complete: %d queries, %d responses, %d suspicious",
             len(queries), len(responses), len(suspicious))

    return {
        "total_queries":    len(queries),
        "total_responses":  len(responses),
        "unique_domains":   len(qname_counts),
        "suspicious_count": len(suspicious),
        "top_queried":      qname_counts.most_common(15),
        "query_types":      dict(qtype_counts),
        "queries":          queries[:200],
        "responses":        responses[:100],
        "suspicious":       suspicious,
    }


def _qtype_str(qtype: int) -> str:
    return {1:"A", 2:"NS", 5:"CNAME", 6:"SOA", 12:"PTR",
            15:"MX", 16:"TXT", 28:"AAAA", 33:"SRV", 255:"ANY"}.get(qtype, str(qtype))


def _is_suspicious(domain: str, label_entropy: float = 0.0) -> bool:
    d = domain.lower()
    if any(p in d for p in SUSPICIOUS_PATTERNS):
        return True
    # Very long subdomain = possible DNS tunneling
    parts = d.split(".")
    if any(len(p) > 40 for p in parts):
        return True
    # High entropy subdomain label = possible DGA
    if label_entropy > 3.5:
        return True
    # Very long total domain name
    if len(d) > 60:
        return True
    return False
