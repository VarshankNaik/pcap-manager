from fastapi import APIRouter, HTTPException
from app.core.pcap_reader      import load_packets
from app.core.detection_engine import run_detection
from app.api.routes.ingest     import _load_cases
from app.core.result_cache     import get as cache_get, set as cache_set

router = APIRouter()

@router.get("/{case_id}")
def get_detections(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "detection")
    if cached:
        return cached
    packets = load_packets(db[case_id]["save_path"])
    alerts  = run_detection(packets)
    result  = {"case_id": case_id, "total_alerts": len(alerts), "alerts": alerts}
    cache_set(case_id, "detection", result)
    return result
