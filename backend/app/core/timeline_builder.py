from scapy.all import IP
from collections import defaultdict

def build_timeline(packets, alerts: list) -> list:
    """Build a chronological timeline of notable events."""
    events = []

    if not packets:
        return events

    events.append({
        "timestamp": float(packets[0].time),
        "event":     "First Packet Captured",
        "detail":    f"Total packets in capture: {len(packets)}"
    })
    events.append({
        "timestamp": float(packets[-1].time),
        "event":     "Last Packet Captured",
        "detail":    "End of capture file"
    })

    bucket = defaultdict(int)
    for pkt in packets:
        bucket[int(pkt.time)] += 1

    if bucket:
        peak_ts  = max(bucket, key=bucket.get)
        peak_cnt = bucket[peak_ts]
        events.append({
            "timestamp": float(peak_ts),
            "event":     "Peak Traffic",
            "detail":    f"{peak_cnt} packets in 1-second window"
        })

    for alert in alerts:
        ev = alert.get("evidence", {})
        ts = ev.get("first_seen")
        if ts:
            events.append({
                "timestamp": ts,
                "event":     f"Attack Detected: {alert['rule']}",
                "detail":    alert.get("explanation", "")
            })

    events.sort(key=lambda x: x["timestamp"])
    return events
