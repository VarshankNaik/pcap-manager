import logging
from fastapi import APIRouter, HTTPException
from app.core.pcap_reader   import load_packets
from app.core.dns_analyzer  import analyze_dns
from app.api.routes.ingest  import _load_cases
from app.core.result_cache  import get as cache_get, set as cache_set

log    = logging.getLogger(__name__)
router = APIRouter()

@router.get("/{case_id}")
def get_dns_analysis(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "dns")
    if cached:
        return cached
    try:
        packets = load_packets(db[case_id]["save_path"])
        result  = {"case_id": case_id, "dns_analysis": analyze_dns(packets)}
        cache_set(case_id, "dns", result)
        return result
    except Exception as e:
        log.exception("DNS analysis failed for case %s: %s", case_id, e)
        raise HTTPException(500, f"DNS analysis error: {e}")
