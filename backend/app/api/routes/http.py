import logging
from fastapi import APIRouter, HTTPException
from app.core.pcap_reader        import load_packets
from app.core.http_reconstructor import reconstruct_http
from app.api.routes.ingest       import _load_cases
from app.core.result_cache       import get as cache_get, set as cache_set

log    = logging.getLogger(__name__)
router = APIRouter()

@router.get("/{case_id}")
def get_http_analysis(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "http")
    # Guard: old cache stored key "http"; new format stores "http_analysis"
    if cached and "http_analysis" in cached:
        return cached
    try:
        packets = load_packets(db[case_id]["save_path"])
        result  = {"case_id": case_id, "http_analysis": reconstruct_http(packets)}
        cache_set(case_id, "http", result)
        return result
    except Exception as e:
        log.exception("HTTP reconstruction failed for case %s: %s", case_id, e)
        raise HTTPException(500, f"HTTP reconstruction error: {e}")
