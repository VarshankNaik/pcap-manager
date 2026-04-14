"""
Payload Inspector
═════════════════
Inspects raw packet payloads for:
 1. Suspicious keyword matches (credentials, shell commands, tokens)
 2. File transfer signatures (magic bytes)
 3. Shannon entropy analysis — high entropy indicates encrypted/obfuscated
    payloads consistent with C2 beacons, ransomware, or DNS tunneling.

Shannon Entropy formula (bits):
  H(X) = -Σ p(x) * log₂(p(x))

Threshold calibration:
  < 3.5 bits   → Low entropy   (plain text, repetitive data)
  3.5 – 6.0    → Medium entropy (compressed text, mixed content)
  6.0 – 7.2    → High entropy  (compressed files, encrypted headers)
  > 7.2 bits   → Very high     (encrypted, random — strong C2/malware indicator)
"""
import math
import re
from collections import Counter
from scapy.all import IP, TCP, UDP, Raw

KEYWORDS = [
    # Credential keywords
    "password", "passwd", "login", "username", "user", "admin", "root",
    "token", "secret", "api_key", "apikey", "authorization",
    # Shell / execution
    "cmd", "shell", "wget", "curl", "exploit", "payload",
    "netcat", "nc -e", "/bin/bash", "/bin/sh", "whoami", "base64", "eval",
    "powershell", "cmd.exe", "meterpreter", "mimikatz",
    # Protocol auth banners / failure messages (FTP, SSH, SMTP, HTTP)
    "USER ", "PASS ", "530 ", "Authentication failed",
    "Login incorrect", "Permission denied", "Invalid password",
    "SSH-2.0", "SSH-1", "220 ",
    "Authorization: Basic", "WWW-Authenticate", "HTTP/1.1 401", "HTTP/1.1 403",
    # DB auth
    "mysql_native_password", "pg_hba", "Access denied for user",
]

FILE_SIGNATURES = {
    b"\x89PNG":      "PNG Image",
    b"\xff\xd8":     "JPEG Image",
    b"PK\x03\x04":  "ZIP Archive",
    b"%PDF":         "PDF Document",
    b"MZ":           "Windows Executable (PE)",
    b"\x7fELF":      "Linux ELF Binary",
    b"Rar!":         "RAR Archive",
    b"\x1f\x8b":    "GZIP Compressed",
    b"MSCF":         "Windows Cabinet",
}

ENTROPY_THRESHOLD_HIGH    = 7.2   # bits — very high: encrypted/random
ENTROPY_THRESHOLD_MEDIUM  = 6.0   # bits — high: compressed/encrypted headers
ENTROPY_THRESHOLD_LOW     = 3.5   # bits — low: plain text / repetitive
ENTROPY_MIN_PAYLOAD_BYTES = 16    # skip tiny payloads (too little data)


# ── Core Entropy Functions ────────────────────────────────────────────────────

def compute_entropy(data: bytes) -> float:
    """
    Compute Shannon entropy of a byte sequence.
    Returns entropy in bits (0.0 – 8.0).

    Reference: Shannon, C.E. (1948). "A Mathematical Theory of Communication".
               Bell System Technical Journal, 27(3), 379–423.
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def entropy_label(entropy: float) -> str:
    """Human-readable label for an entropy value."""
    if entropy >= ENTROPY_THRESHOLD_HIGH:
        return "VERY HIGH"
    if entropy >= ENTROPY_THRESHOLD_MEDIUM:
        return "HIGH"
    if entropy >= 3.5:
        return "MEDIUM"
    return "LOW"


# ── Keyword / File Helpers ────────────────────────────────────────────────────

def extract_printable(data: bytes) -> list:
    """Extract printable ASCII strings (min length 6)."""
    result = re.findall(rb"[ -~]{6,}", data)
    return [s.decode("ascii", errors="ignore") for s in result]


def search_keywords(strings: list) -> list:
    """Return keyword hits found in extracted strings."""
    hits = []
    for s in strings:
        for kw in KEYWORDS:
            if kw.lower() in s.lower():
                hits.append({"keyword": kw, "context": s[:120]})
    return hits


def detect_file_transfer(data: bytes) -> str | None:
    """Check payload bytes against known file magic signatures."""
    for sig, name in FILE_SIGNATURES.items():
        if data.startswith(sig):
            return name
    return None


# ── Main Inspector ────────────────────────────────────────────────────────────

def inspect_payloads(packets) -> dict:
    results = {
        "keyword_hits":       [],
        "file_transfers":     [],
        "total_payloads":     0,
        "high_entropy_packets": [],
        "entropy_analysis": {
            "total_analysed":     0,
            "very_high_count":    0,
            "high_count":         0,
            "medium_count":       0,
            "low_count":          0,
            "mean_entropy":       0.0,
            "max_entropy":        0.0,
        },
    }

    entropy_values = []

    for pkt in packets:
        if not pkt.haslayer(Raw):
            continue

        raw_data = bytes(pkt[Raw].load)
        results["total_payloads"] += 1
        src = pkt[IP].src if pkt.haslayer(IP) else "unknown"
        dst = pkt[IP].dst if pkt.haslayer(IP) else "unknown"
        ts  = float(pkt.time)

        # ── Entropy ──────────────────────────────────────────────────────────
        if len(raw_data) >= ENTROPY_MIN_PAYLOAD_BYTES:
            ent   = compute_entropy(raw_data)
            label = entropy_label(ent)
            entropy_values.append(ent)

            ea = results["entropy_analysis"]
            ea["total_analysed"] += 1
            if label == "VERY HIGH": ea["very_high_count"] += 1
            elif label == "HIGH":    ea["high_count"]      += 1
            elif label == "MEDIUM":  ea["medium_count"]    += 1
            else:                    ea["low_count"]        += 1

            if ent >= ENTROPY_THRESHOLD_HIGH:
                results["high_entropy_packets"].append({
                    "src":           src,
                    "dst":           dst,
                    "timestamp":     ts,
                    "entropy":       ent,
                    "entropy_label": label,
                    "payload_size":  len(raw_data),
                    "threat_hint":   "Possible encrypted C2 channel, ransomware, or data exfiltration",
                })

        # ── Keyword search ───────────────────────────────────────────────────
        strings = extract_printable(raw_data)
        hits    = search_keywords(strings)
        if hits:
            results["keyword_hits"].append({
                "src": src, "dst": dst,
                "timestamp": ts,
                "hits": hits,
            })

        # ── File transfer detection ──────────────────────────────────────────
        ft = detect_file_transfer(raw_data)
        if ft:
            results["file_transfers"].append({
                "type":      ft,
                "timestamp": ts,
                "src":       src,
                "dst":       dst,
                "size":      len(raw_data),
            })

    # ── Finalise entropy stats ───────────────────────────────────────────────
    if entropy_values:
        ea = results["entropy_analysis"]
        ea["mean_entropy"] = round(sum(entropy_values) / len(entropy_values), 4)
        ea["max_entropy"]  = round(max(entropy_values), 4)

    return results
