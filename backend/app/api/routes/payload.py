from fastapi import APIRouter, HTTPException
from app.core.pcap_reader       import load_packets
from app.core.payload_inspector import inspect_payloads
from app.api.routes.ingest      import _load_cases
from app.core.result_cache      import get as cache_get, set as cache_set

router = APIRouter()

@router.get("/{case_id}")
def get_payload(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "payload")
    if cached:
        return cached
    packets = load_packets(db[case_id]["save_path"])
    result  = {"case_id": case_id, "payload_analysis": inspect_payloads(packets)}
    cache_set(case_id, "payload", result)
    return result
