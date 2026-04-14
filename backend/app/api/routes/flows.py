from fastapi import APIRouter, HTTPException
from app.core.pcap_reader import load_packets
from app.core.flow_builder import build_flows
from app.api.routes.ingest import _load_cases
from app.core.result_cache import get as cache_get, set as cache_set

router = APIRouter()

@router.get("/{case_id}")
def get_flows(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "flows")
    if cached:
        return cached
    packets = load_packets(db[case_id]["save_path"])
    result  = {"case_id": case_id, "flows": build_flows(packets)}
    cache_set(case_id, "flows", result)
    return result
