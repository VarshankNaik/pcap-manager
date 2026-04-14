from scapy.all import IP, TCP, Raw
import re

COMMON_HTTP_PORTS = {80, 8080, 8000, 8888, 3000, 5000}

def reconstruct_http(packets) -> dict:
    requests  = []
    responses = []
    streams   = {}  # (src,sport,dst,dport) -> bytes

    # Reassemble TCP streams
    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        src   = pkt[IP].src
        dst   = pkt[IP].dst
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport

        key = (src, sport, dst, dport)
        if key not in streams:
            streams[key] = {"data": b"", "ts": float(pkt.time), "src": src, "dst": dst, "sport": sport, "dport": dport}
        streams[key]["data"] += bytes(pkt[Raw].load)

    # Parse HTTP from streams
    for key, stream in streams.items():
        data = stream["data"]
        ts   = stream["ts"]
        src  = stream["src"]
        dst  = stream["dst"]
        dport= stream["dport"]
        sport= stream["sport"]

        # HTTP Requests
        req_matches = re.finditer(
            rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) .+? HTTP/1\.[01]\r\n",
            data
        )
        for m in req_matches:
            try:
                block     = data[m.start():]
                end       = block.find(b"\r\n\r\n")
                header_block = block[:end] if end != -1 else block[:512]
                lines     = header_block.decode("utf-8", errors="ignore").split("\r\n")
                req_line  = lines[0]
                headers   = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, _, v = line.partition(":")
                        headers[k.strip()] = v.strip()

                method, path, version = (req_line.split(" ") + ["", "", ""])[:3]
                body_start = m.start() + end + 4 if end != -1 else None
                body = b""
                if body_start:
                    body = data[body_start:body_start+512]

                requests.append({
                    "timestamp": ts,
                    "src": src, "dst": dst,
                    "sport": sport, "dport": dport,
                    "method":  method,
                    "path":    path,
                    "uri":     path,   # alias used by frontend
                    "version": version,
                    "host":    headers.get("Host", dst),
                    "headers": headers,
                    "body_preview": body.decode("utf-8", errors="ignore")[:200] if body else "",
                    "suspicious": _is_suspicious_request(path, headers, body),
                })
            except Exception:
                pass

        # HTTP Responses
        resp_matches = re.finditer(rb"HTTP/1\.[01] (\d{3})", data)
        for m in resp_matches:
            try:
                block  = data[m.start():]
                end    = block.find(b"\r\n\r\n")
                header_block = block[:end] if end != -1 else block[:512]
                lines  = header_block.decode("utf-8", errors="ignore").split("\r\n")
                status_line = lines[0]
                headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, _, v = line.partition(":")
                        headers[k.strip()] = v.strip()

                parts       = status_line.split(" ", 2)
                status_code = int(parts[1]) if len(parts) > 1 else 0
                body_start  = m.start() + end + 4 if end != -1 else None
                body        = data[body_start:body_start+512] if body_start else b""

                responses.append({
                    "timestamp":   ts,
                    "src": src, "dst": dst,
                    "status_code": status_code,
                    "status_text": parts[2] if len(parts) > 2 else "",
                    "content_type": headers.get("Content-Type", ""),
                    "content_length": headers.get("Content-Length", ""),
                    "server":      headers.get("Server", ""),
                    "body_preview": body.decode("utf-8", errors="ignore")[:200] if body else "",
                })
            except Exception:
                pass

    # Flag suspicious
    suspicious = [r for r in requests if r.get("suspicious")]
    unique_hosts = len(set(r.get("host", "") for r in requests if r.get("host")))

    return {
        "total_requests":   len(requests),
        "total_responses":  len(responses),
        "unique_hosts":     unique_hosts,
        "suspicious_count": len(suspicious),
        "requests":         requests[:100],
        "responses":        responses[:100],
        "suspicious":       suspicious,
        "methods":          _count_methods(requests),
        "status_codes":     _count_status(responses),
        "top_hosts":        _top_hosts(requests),
    }

def _is_suspicious_request(path: str, headers: dict, body: bytes) -> bool:
    suspicious_paths = [
        "/shell", "/cmd", "/exec", "/eval", "/upload",
        "/../", "/etc/passwd", "/wp-admin", "/.env",
        "/phpinfo", "/admin", "/login", "/.git",
    ]
    suspicious_agents = ["sqlmap", "nikto", "nmap", "masscan", "zgrab"]
    p = path.lower()
    ua = headers.get("User-Agent", "").lower()
    if any(s in p for s in suspicious_paths):
        return True
    if any(s in ua for s in suspicious_agents):
        return True
    body_str = body.decode("utf-8", errors="ignore").lower()
    if any(kw in body_str for kw in ["<script>", "union select", "exec(", "eval(", "passwd"]):
        return True
    return False

def _count_methods(requests):
    c = {}
    for r in requests:
        c[r["method"]] = c.get(r["method"], 0) + 1
    return c

def _count_status(responses):
    c = {}
    for r in responses:
        k = str(r["status_code"])
        c[k] = c.get(k, 0) + 1
    return c

def _top_hosts(requests):
    c = {}
    for r in requests:
        h = r.get("host", "")
        if h:
            c[h] = c.get(h, 0) + 1
    return sorted(c.items(), key=lambda x: x[1], reverse=True)[:10]
