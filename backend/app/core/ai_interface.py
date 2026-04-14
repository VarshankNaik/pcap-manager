"""
AI Interface
────────────
Calls Anthropic Claude API for alert explanation and threat narrative.
Set ANTHROPIC_API_KEY in your .env or environment to enable.
Falls back to rule-based explanation if key is not set.
"""
import os
import json
import urllib.request
import urllib.error

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_URL     = "https://api.anthropic.com/v1/messages"
MODEL             = "claude-haiku-4-5-20251001"   # fast + cheap for analysis

def _call_claude(prompt: str, max_tokens: int = 400) -> str:
    if not ANTHROPIC_API_KEY:
        return None
    payload = json.dumps({
        "model":      MODEL,
        "max_tokens": max_tokens,
        "messages":   [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        ANTHROPIC_URL,
        data=payload,
        headers={
            "Content-Type":      "application/json",
            "x-api-key":         ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
            return data["content"][0]["text"].strip()
    except Exception as e:
        return None

def explain_alert(alert: dict) -> str:
    """Return AI-generated explanation for a detection alert."""
    rule     = alert.get("rule", "Unknown")
    evidence = alert.get("evidence", {})
    fallback = alert.get("explanation", "No explanation available.")

    prompt = (
        f"You are a network forensics analyst. Explain this security alert concisely "
        f"in 2-3 sentences for an analyst report. Be specific about the threat.\n\n"
        f"Alert: {rule}\n"
        f"Evidence: {json.dumps(evidence, indent=2)}\n\n"
        f"Provide only the explanation, no preamble."
    )
    result = _call_claude(prompt, max_tokens=200)
    return result if result else fallback

def score_flows(flows: list) -> list:
    """
    Return anomaly scores for each flow using the local Isolation Forest ML engine.
    Delegates to anomaly_engine.train_and_score() — fully local, no API key.
    Falls back to heuristics if sklearn unavailable (graceful degradation).
    """
    from app.core.anomaly_engine import train_and_score
    return train_and_score(flows)

def generate_report_narrative(context: dict) -> str:
    """Generate a natural language forensic narrative for the report."""
    filename   = context.get("filename", "unknown")
    total_pkts = context.get("total_packets", 0)
    alerts     = context.get("alerts", [])
    total_flows= context.get("total_flows", 0)

    fallback = (
        f"Analysis of {filename} revealed {total_pkts} packets across "
        f"{total_flows} network flows. "
        + (f"{len(alerts)} security alerts were identified requiring attention."
           if alerts else "No security threats were detected.")
    )

    if not ANTHROPIC_API_KEY:
        return fallback

    high   = [a for a in alerts if a.get("severity") == "HIGH"]
    medium = [a for a in alerts if a.get("severity") == "MEDIUM"]

    prompt = (
        f"You are a network forensics expert writing a professional report narrative. "
        f"Write a 3-4 sentence executive summary for this PCAP analysis.\n\n"
        f"File: {filename}\n"
        f"Packets: {total_pkts}\n"
        f"Flows: {total_flows}\n"
        f"High severity alerts: {len(high)}\n"
        f"Medium severity alerts: {len(medium)}\n"
        f"Alert types: {[a.get('rule') for a in alerts]}\n\n"
        f"Write only the narrative paragraph, professional tone, no bullet points."
    )
    result = _call_claude(prompt, max_tokens=300)
    return result if result else fallback

def analyze_suspicious_payload(hits: list) -> str:
    """Summarize suspicious payload findings."""
    if not hits:
        return "No suspicious payload content detected."

    fallback = f"{len(hits)} packets contained suspicious keyword matches including credentials or shell commands."

    if not ANTHROPIC_API_KEY:
        return fallback

    sample = hits[:5]
    prompt = (
        f"You are a malware analyst. Summarize these suspicious payload findings "
        f"in 2-3 sentences. Focus on what attack technique this suggests.\n\n"
        f"Findings: {json.dumps(sample, indent=2)}\n\n"
        f"Provide only the summary, no preamble."
    )
    result = _call_claude(prompt, max_tokens=200)
    return result if result else fallback
