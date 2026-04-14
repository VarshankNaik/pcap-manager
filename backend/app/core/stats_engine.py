from scapy.all import IP, TCP, UDP, ICMP, DNS
from collections import Counter

def compute_stats(packets) -> dict:
    protocol_counts = Counter()
    src_ips         = Counter()
    dst_ips         = Counter()
    src_ports       = Counter()
    dst_ports       = Counter()
    total_bytes     = 0

    for pkt in packets:
        total_bytes += len(pkt)

        if pkt.haslayer(IP):
            src_ips[pkt[IP].src] += 1
            dst_ips[pkt[IP].dst] += 1

            if pkt.haslayer(TCP):
                protocol_counts["TCP"] += 1
                src_ports[pkt[TCP].sport] += 1
                dst_ports[pkt[TCP].dport] += 1
            elif pkt.haslayer(UDP):
                protocol_counts["UDP"] += 1
                src_ports[pkt[UDP].sport] += 1
                dst_ports[pkt[UDP].dport] += 1
            elif pkt.haslayer(ICMP):
                protocol_counts["ICMP"] += 1

            if pkt.haslayer(DNS):
                protocol_counts["DNS"] += 1
        else:
            protocol_counts["OTHER"] += 1

    return {
        "protocol_distribution": dict(protocol_counts),
        "total_bytes":           total_bytes,
        "top_source_ips":        src_ips.most_common(10),
        "top_destination_ips":   dst_ips.most_common(10),
        "top_source_ports":      src_ports.most_common(10),
        "top_dest_ports":        dst_ports.most_common(10),
    }
