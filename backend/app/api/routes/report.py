from fastapi import APIRouter, HTTPException
from app.core.pcap_reader      import load_packets, get_packet_summary
from app.core.hasher           import compute_hashes
from app.core.stats_engine     import compute_stats
from app.core.flow_builder     import build_flows
from app.core.detection_engine import run_detection
from app.core.timeline_builder import build_timeline
from app.api.routes.ingest     import _load_cases
from datetime import datetime, timezone

router = APIRouter()

@router.get("/{case_id}")
def get_report(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    case     = db[case_id]
    packets  = load_packets(case["save_path"])
    alerts   = run_detection(packets)
    flows    = build_flows(packets)
    timeline = build_timeline(packets, alerts)
    return {
        "case_id":        case_id,
        "filename":       case["filename"],
        "analyst":        case.get("analyst", "analyst"),
        "ingestion_time": case.get("ingestion_time"),
        "generated_at":   datetime.now(timezone.utc).isoformat(),
        "file_size":      case["file_size"],
        "hashes":         case["hashes"],
        "summary":        case["summary"],
        "stats":          compute_stats(packets),
        "total_flows":    len(flows),
        "total_alerts":   len(alerts),
        "alerts":         alerts,
        "timeline":       timeline,
        "notes":          case.get("notes", ""),
    }
