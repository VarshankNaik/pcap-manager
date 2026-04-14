import socket
import urllib.request
import urllib.error
import json
import ipaddress

# Simple in-memory cache so we don't hammer the API
_cache: dict = {}

PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
]

def is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_RANGES)
    except ValueError:
        return True

def lookup_ip(ip: str) -> dict:
    if ip in _cache:
        return _cache[ip]

    if is_private(ip):
        result = {"ip": ip, "private": True, "country": "Private", "country_code": "—",
                  "city": "LAN", "org": "Private Network", "lat": None, "lon": None}
        _cache[ip] = result
        return result

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,org,lat,lon"
        req = urllib.request.Request(url, headers={"User-Agent": "pcap-manager/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            result = {
                "ip":           ip,
                "private":      False,
                "country":      data.get("country", "Unknown"),
                "country_code": data.get("countryCode", "??"),
                "city":         data.get("city", "Unknown"),
                "org":          data.get("org", "Unknown"),
                "lat":          data.get("lat"),
                "lon":          data.get("lon"),
            }
        else:
            result = {"ip": ip, "private": False, "country": "Unknown",
                      "country_code": "??", "city": "Unknown", "org": "Unknown",
                      "lat": None, "lon": None}
    except Exception:
        result = {"ip": ip, "private": False, "country": "Lookup Failed",
                  "country_code": "??", "city": "—", "org": "—",
                  "lat": None, "lon": None}

    _cache[ip] = result
    return result

def enrich_ips(ip_list: list) -> list:
    """Given a list of IPs, return enriched geo data for each."""
    return [lookup_ip(ip) for ip in ip_list]

def get_top_ips_geo(stats_data: dict) -> list:
    """Enrich top source + destination IPs from stats."""
    src_ips = [ip for ip, _ in (stats_data.get("top_source_ips") or [])[:10]]
    dst_ips = [ip for ip, _ in (stats_data.get("top_destination_ips") or [])[:10]]
    all_ips = list(dict.fromkeys(src_ips + dst_ips))  # dedupe, preserve order
    return enrich_ips(all_ips)
