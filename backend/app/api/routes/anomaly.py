"""
Anomaly API Route
─────────────────
GET /api/anomaly/{case_id}
Loads flows for a case, runs the Isolation Forest anomaly engine,
returns scored flows + summary statistics.
"""
from fastapi import APIRouter, HTTPException
from app.core.pcap_reader    import load_packets
from app.core.flow_builder   import build_flows
from app.core.anomaly_engine import train_and_score, get_summary
from app.core.payload_inspector import inspect_payloads
from app.api.routes.ingest   import _load_cases

router = APIRouter()


@router.get("/{case_id}")
def get_anomaly(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")

    packets       = load_packets(db[case_id]["save_path"])
    flows         = build_flows(packets)
    scored        = train_and_score(flows)
    summary       = get_summary(scored)
    payload_data  = inspect_payloads(packets)

    return {
        "case_id":         case_id,
        "summary":         summary,
        "scored_flows":    scored[:100],   # cap at 100 for response size
        "payload_entropy": payload_data.get("entropy_analysis", {}),
        "high_entropy_packets": payload_data.get("high_entropy_packets", [])[:20],
    }
