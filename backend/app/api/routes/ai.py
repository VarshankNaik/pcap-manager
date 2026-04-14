from fastapi import APIRouter, HTTPException
from app.core.pcap_reader      import load_packets
from app.core.detection_engine import run_detection
from app.core.flow_builder     import build_flows
from app.core.payload_inspector import inspect_payloads
from app.core.ai_interface     import explain_alert, generate_report_narrative, score_flows, analyze_suspicious_payload
from app.api.routes.ingest     import _load_cases
import os

router = APIRouter()

@router.get("/{case_id}")
def get_ai_analysis(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")

    case    = db[case_id]
    packets = load_packets(case["save_path"])
    alerts  = run_detection(packets)
    flows   = build_flows(packets)
    payload = inspect_payloads(packets)

    # Enrich each alert with AI explanation
    enriched_alerts = []
    for alert in alerts:
        enriched_alerts.append({
            **alert,
            "ai_explanation": explain_alert(alert)
        })

    # Scored flows
    scored = score_flows(flows[:50])  # limit for performance

    # Narrative
    narrative = generate_report_narrative({
        "filename":      case["filename"],
        "total_packets": case["summary"]["total_packets"],
        "total_flows":   len(flows),
        "alerts":        alerts,
    })

    # Payload summary
    payload_summary = analyze_suspicious_payload(payload.get("keyword_hits", []))

    return {
        "case_id":         case_id,
        "ai_enabled":      bool(os.getenv("ANTHROPIC_API_KEY")),
        "narrative":       narrative,
        "enriched_alerts": enriched_alerts,
        "scored_flows":    scored,
        "payload_summary": payload_summary,
    }
