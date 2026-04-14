from scapy.all import rdpcap
from pathlib   import Path

ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}

# Magic bytes for pcap / pcapng
PCAP_MAGIC   = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

def validate_pcap(filename: str) -> bool:
    return Path(filename).suffix.lower() in ALLOWED_EXTENSIONS

def validate_magic(file_path: str) -> bool:
    """Verify file magic bytes match pcap/pcapng format."""
    with open(file_path, "rb") as f:
        header = f.read(4)
    return header in PCAP_MAGIC or header == PCAPNG_MAGIC

def load_packets(file_path: str):
    try:
        return rdpcap(file_path)
    except Exception as e:
        raise ValueError(f"Failed to read PCAP file: {e}")

def get_packet_summary(packets) -> dict:
    return {
        "total_packets":   len(packets),
        "first_timestamp": float(packets[0].time)  if packets else None,
        "last_timestamp":  float(packets[-1].time) if packets else None,
        "duration_seconds": round(float(packets[-1].time) - float(packets[0].time), 4)
                            if len(packets) > 1 else 0,
    }
