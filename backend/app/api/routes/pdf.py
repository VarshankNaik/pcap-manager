from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from app.core.pcap_reader      import load_packets, get_packet_summary
from app.core.hasher           import compute_hashes
from app.core.stats_engine     import compute_stats
from app.core.flow_builder     import build_flows
from app.core.detection_engine import run_detection
from app.core.timeline_builder import build_timeline
from app.core.ai_interface     import generate_report_narrative
from app.api.routes.ingest     import _load_cases
from datetime  import datetime, timezone
from io        import BytesIO
from reportlab.lib.pagesizes   import A4
from reportlab.lib.styles      import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units       import cm
from reportlab.lib             import colors
from reportlab.platypus        import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER

router = APIRouter()

# ── colour palette ──────────────────────────────────────────────────
C_BG      = colors.HexColor("#04070f")
C_ACCENT  = colors.HexColor("#00d4ff")
C_TEXT    = colors.HexColor("#c8d8f0")
C_MUTED   = colors.HexColor("#6a80a0")
C_RED     = colors.HexColor("#ff3355")
C_ORANGE  = colors.HexColor("#ff5c35")
C_YELLOW  = colors.HexColor("#ffd700")
C_GREEN   = colors.HexColor("#00ff88")
C_SURFACE = colors.HexColor("#080d1a")
C_BORDER  = colors.HexColor("#162035")

def _sev_color(sev):
    return {"HIGH": C_RED, "MEDIUM": C_ORANGE, "LOW": C_YELLOW}.get(sev, C_MUTED)

def _build_styles():
    base = getSampleStyleSheet()
    def s(name, **kw):
        return ParagraphStyle(name, **kw)
    return {
        "title":    s("title",    fontName="Helvetica-Bold",  fontSize=22, textColor=C_ACCENT,  spaceAfter=4),
        "subtitle": s("subtitle", fontName="Helvetica",       fontSize=10, textColor=C_MUTED,   spaceAfter=2),
        "section":  s("section",  fontName="Helvetica-Bold",  fontSize=11, textColor=C_ACCENT,  spaceBefore=14, spaceAfter=6),
        "body":     s("body",     fontName="Helvetica",       fontSize=9,  textColor=C_TEXT,    spaceAfter=4, leading=14),
        "mono":     s("mono",     fontName="Courier",         fontSize=8,  textColor=C_ACCENT,  spaceAfter=2, leading=12),
        "alert_h":  s("alert_h",  fontName="Helvetica-Bold",  fontSize=9,  textColor=C_TEXT,    spaceAfter=2),
        "muted":    s("muted",    fontName="Helvetica",       fontSize=8,  textColor=C_MUTED,   spaceAfter=2),
        "green":    s("green",    fontName="Helvetica-Bold",  fontSize=9,  textColor=C_GREEN,   spaceAfter=4),
    }

def _table_style(header_color=C_SURFACE):
    return TableStyle([
        ("BACKGROUND",  (0,0), (-1,0),  header_color),
        ("TEXTCOLOR",   (0,0), (-1,0),  C_ACCENT),
        ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,0),  8),
        ("FONTNAME",    (0,1), (-1,-1), "Courier"),
        ("FONTSIZE",    (0,1), (-1,-1), 7),
        ("TEXTCOLOR",   (0,1), (-1,-1), C_TEXT),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [C_BG, C_SURFACE]),
        ("GRID",        (0,0), (-1,-1), 0.3, C_BORDER),
        ("LEFTPADDING", (0,0), (-1,-1), 6),
        ("RIGHTPADDING",(0,0), (-1,-1), 6),
        ("TOPPADDING",  (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1), 4),
    ])

def _fmtbytes(b):
    return f"{b/1048576:.2f} MB" if b > 1048576 else f"{b/1024:.1f} KB"

def _fmtts(ts):
    if not ts:
        return "—"
    return datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")

@router.get("/{case_id}")
def export_pdf(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")

    case     = db[case_id]
    packets  = load_packets(case["save_path"])
    alerts   = run_detection(packets)
    flows    = build_flows(packets)
    timeline = build_timeline(packets, alerts)
    stats    = compute_stats(packets)
    narrative= generate_report_narrative({
        "filename":      case["filename"],
        "total_packets": case["summary"]["total_packets"],
        "total_flows":   len(flows),
        "alerts":        alerts,
    })

    buf    = BytesIO()
    styles = _build_styles()
    doc    = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm,  bottomMargin=2*cm,
        title=f"Forensic Report — {case['filename']}",
    )

    story = []
    W = A4[0] - 4*cm   # usable width

    # ── Cover ──────────────────────────────────────────────────────
    story.append(Paragraph("FORENSIC ANALYSIS REPORT", styles["title"]))
    story.append(Paragraph("Network Forensics &amp; Attack Detection Platform — PCAP Manager", styles["subtitle"]))
    story.append(HRFlowable(width=W, color=C_ACCENT, thickness=0.5, spaceAfter=10))

    meta = [
        ["Case ID",        case["case_id"]],
        ["Analyst",        case.get("analyst","analyst")],
        ["File",           case["filename"]],
        ["File Size",      _fmtbytes(case["file_size"])],
        ["Total Packets",  str(case["summary"]["total_packets"])],
        ["Ingestion Time", case.get("ingestion_time","")[:19].replace("T"," ")+" UTC"],
        ["Report Generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")],
    ]
    t = Table([[Paragraph(k, styles["muted"]), Paragraph(v, styles["mono"])] for k,v in meta],
              colWidths=[4*cm, W-4*cm])
    t.setStyle(_table_style())
    story.append(t)
    story.append(Spacer(1, 12))

    # ── Hashes ─────────────────────────────────────────────────────
    story.append(Paragraph("// HASH VERIFICATION", styles["section"]))
    h = case.get("hashes", {})
    ht = Table([
        [Paragraph("MD5",    styles["muted"]), Paragraph(h.get("md5","—"),    styles["mono"])],
        [Paragraph("SHA256", styles["muted"]), Paragraph(h.get("sha256","—"), styles["mono"])],
    ], colWidths=[3*cm, W-3*cm])
    ht.setStyle(_table_style())
    story.append(ht)
    story.append(Spacer(1, 8))

    # ── Executive Summary ──────────────────────────────────────────
    story.append(Paragraph("// EXECUTIVE SUMMARY", styles["section"]))
    story.append(Paragraph(narrative, styles["body"]))
    story.append(Spacer(1, 8))

    # ── Stats ──────────────────────────────────────────────────────
    story.append(Paragraph("// TRAFFIC STATISTICS", styles["section"]))
    proto = stats.get("protocol_distribution", {})
    if proto:
        pdata = [["Protocol", "Packets"]] + [[k, str(v)] for k,v in sorted(proto.items(), key=lambda x:-x[1])]
        pt = Table(pdata, colWidths=[5*cm, 5*cm])
        pt.setStyle(_table_style())
        story.append(pt)
    story.append(Spacer(1, 8))

    # ── Alerts ─────────────────────────────────────────────────────
    story.append(Paragraph(f"// SECURITY ALERTS  ({len(alerts)} total)", styles["section"]))
    if not alerts:
        story.append(Paragraph("✓ No threats detected.", styles["green"]))
    else:
        for a in alerts:
            c = _sev_color(a["severity"])
            mitre_id   = a.get("mitre_technique_id", "")
            mitre_name = a.get("mitre_technique_name", "")
            mitre_tact = a.get("mitre_tactic", "")
            block = [
                Paragraph(f"[{a['severity']}] {a['rule']}", ParagraphStyle(
                    "ah", fontName="Helvetica-Bold", fontSize=9, textColor=c, spaceAfter=2)),
                Paragraph(a.get("explanation",""), styles["body"]),
            ]
            if mitre_id:
                block.append(Paragraph(
                    f"MITRE ATT&CK: {mitre_id} — {mitre_name} ({mitre_tact})",
                    ParagraphStyle("mitre", fontName="Courier", fontSize=7,
                                   textColor=colors.HexColor("#b48cff"), spaceAfter=2)))
            ev = a.get("evidence", {})
            if ev:
                ev_str = "  ".join(f"{k.replace('_',' ').upper()}: {v}" for k,v in ev.items())
                block.append(Paragraph(ev_str, styles["muted"]))
            story.append(KeepTogether(block))
            story.append(HRFlowable(width=W, color=C_BORDER, thickness=0.3, spaceAfter=4))

    # ── Timeline ───────────────────────────────────────────────────
    story.append(Paragraph("// TIMELINE", styles["section"]))
    if timeline:
        tdata = [["Timestamp", "Event", "Detail"]]
        for ev in timeline:
            tdata.append([
                _fmtts(ev.get("timestamp")),
                ev.get("event",""),
                ev.get("detail","")[:80],
            ])
        tt = Table(tdata, colWidths=[4.5*cm, 5*cm, W-9.5*cm])
        tt.setStyle(_table_style())
        story.append(tt)

    # ── Entropy Analysis (Shannon) ───────────────────────────────────────────
    from app.core.payload_inspector import inspect_payloads
    payload_data = inspect_payloads(packets)
    ea = payload_data.get("entropy_analysis", {})
    if ea.get("total_analysed", 0) > 0:
        story.append(Spacer(1, 8))
        story.append(Paragraph("// PAYLOAD ENTROPY ANALYSIS  H(X) = −Σ p(x)·log₂(p(x))", styles["section"]))
        edata = [
            ["Metric", "Value"],
            ["Total payloads analysed", str(ea.get("total_analysed",0))],
            ["Very high entropy (>7.2 bits)", str(ea.get("very_high_count",0))],
            ["High entropy (6.0-7.2 bits)",  str(ea.get("high_count",0))],
            ["Mean entropy",                f"{ea.get('mean_entropy',0):.4f} bits"],
            ["Max entropy",                 f"{ea.get('max_entropy',0):.4f} bits"],
        ]
        et = Table(edata, colWidths=[8*cm, W-8*cm])
        et.setStyle(_table_style())
        story.append(et)
        if ea.get("very_high_count", 0) > 0:
            story.append(Spacer(1, 4))
            story.append(Paragraph(
                f"⚠ WARNING: {ea['very_high_count']} payload(s) with entropy >7.2 bits detected. "
                "This may indicate encrypted C2 communications, ransomware, or data exfiltration. "
                "Reference: Shannon, C.E. (1948). A Mathematical Theory of Communication.",
                ParagraphStyle("warn", fontName="Helvetica", fontSize=8, textColor=C_RED, spaceAfter=4)
            ))

    # ── Analyst Notes ───────────────────────────────────────────────────
    notes = case.get("notes", "").strip()
    if notes:
        story.append(Spacer(1, 8))
        story.append(Paragraph("// ANALYST NOTES", styles["section"]))
        story.append(Paragraph(notes, styles["body"]))

    story.append(Spacer(1, 12))
    story.append(HRFlowable(width=W, color=C_BORDER, thickness=0.5, spaceAfter=6))
    story.append(Paragraph(
        f"Generated by PCAP Manager · Case {case_id} · {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        styles["muted"]
    ))

    doc.build(story)
    buf.seek(0)

    return StreamingResponse(
        buf,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=forensic_report_{case_id[:8]}.pdf"}
    )
