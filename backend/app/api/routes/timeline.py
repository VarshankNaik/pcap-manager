from fastapi import APIRouter, HTTPException
from app.core.pcap_reader      import load_packets
from app.core.detection_engine import run_detection
from app.core.timeline_builder import build_timeline
from app.api.routes.ingest     import _load_cases
from app.core.result_cache     import get as cache_get, set as cache_set

router = APIRouter()

@router.get("/{case_id}")
def get_timeline(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "timeline")
    if cached:
        return cached
    packets  = load_packets(db[case_id]["save_path"])
    # Re-use cached detection if available (avoids double parse)
    det = cache_get(case_id, "detection")
    alerts   = det["alerts"] if det else run_detection(packets)
    timeline = build_timeline(packets, alerts)
    result   = {"case_id": case_id, "timeline": timeline}
    cache_set(case_id, "timeline", result)
    return result
