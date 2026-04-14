"""
Anomaly Engine v2 — Local ML-based Network Flow Anomaly Detection
══════════════════════════════════════════════════════════════════
Uses scikit-learn Isolation Forest (unsupervised, no labels, no API keys).
Trained fresh on each capture's own flows — no pre-trained model needed.

Feature vector expanded to 12 dimensions (was 9):
  9 original features + rst_ratio + session_count + is_auth_port

The new features dramatically improve brute-force flow detection:
  - rst_ratio:     High RST / total frames = repeated auth failures
  - session_count: Many sub-sessions on one flow = many login attempts
  - is_auth_port:  Flags flows targeting known credential-auth services

Academic reference:
  Liu, F.T., Ting, K.M., Zhou, Z.H. (2008).
  "Isolation Forest". ICDM 2008, pp. 413-422. IEEE.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import MinMaxScaler
    _SKLEARN_AVAILABLE = True
except ImportError:
    _SKLEARN_AVAILABLE = False

# Auth-service ports (aligned with detection_engine)
_AUTH_PORTS = {
    21, 22, 23, 25, 80, 110, 143, 443, 445,
    1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8080, 8443, 27017,
}


# ── Feature extraction ────────────────────────────────────────────────────────

def _extract_features(flow: dict) -> List[float]:
    """
    Extract 12 numerical features from a flow record.

    Features:
      0  packet_count       — total packets in flow
      1  bytes_transferred  — total bytes
      2  duration_seconds   — session duration
      3  dst_port           — destination port number
      4  packets_per_sec    — packet_count / duration
      5  bytes_per_sec      — bytes / duration
      6  avg_packet_size    — bytes / packet_count
      7  ephemeral_src      — 1 if src_port > 49152 (client-initiated)
      8  well_known_dst     — 1 if dst_port < 1024
      9  rst_ratio          — RST frames / total frames (NEW: auth failure signal)
      10 session_count      — sub-sessions (SYN count within flow) (NEW)
      11 is_auth_port       — 1 if dst_port is a known auth service  (NEW)
    """
    pkt_count   = float(flow.get("packet_count", 0))
    byte_count  = float(flow.get("bytes_transferred", 0))
    duration    = float(flow.get("duration_seconds", 0))
    dst_port    = float(flow.get("dst_port", 0))
    src_port    = float(flow.get("src_port", 0))
    flags_seen  = flow.get("flags_seen", {})
    session_cnt = float(flow.get("session_count", 1))

    pps       = pkt_count / duration    if duration > 0 else pkt_count
    bps       = byte_count / duration   if duration > 0 else byte_count
    avg_pkt   = byte_count / pkt_count  if pkt_count > 0 else 0
    ephemeral  = 1.0 if src_port > 49152 else 0.0
    well_known = 1.0 if 0 < dst_port < 1024 else 0.0
    rst_count  = float(flags_seen.get("RST", 0))
    rst_ratio  = rst_count / pkt_count  if pkt_count > 0 else 0.0
    is_auth    = 1.0 if int(dst_port) in _AUTH_PORTS else 0.0

    return [
        pkt_count, byte_count, duration, dst_port,
        pps, bps, avg_pkt, ephemeral, well_known,
        rst_ratio, session_cnt, is_auth,
    ]


def _heuristic_score(flow: dict) -> tuple:
    """Fallback heuristic when scikit-learn is unavailable."""
    pkt      = flow.get("packet_count", 0)
    byt      = flow.get("bytes_transferred", 0)
    dur      = flow.get("duration_seconds", 0)
    rst_r    = 0.0
    flags    = flow.get("flags_seen", {})
    if pkt > 0:
        rst_r = flags.get("RST", 0) / pkt
    sess     = flow.get("session_count", 1)
    dst_port = flow.get("dst_port", 0)
    is_auth  = dst_port in _AUTH_PORTS

    # Brute-force heuristic: many sessions on auth port with high RST ratio
    if is_auth and sess >= 10 and rst_r > 0.3:
        return 0.88, f"Many sessions ({sess}) with high RST ratio ({rst_r:.2f}) on auth port — likely brute force"
    if pkt > 1000:
        return 0.82, "Very high packet count"
    if byt > 10_000_000:
        return 0.75, "Large data transfer (>10 MB)"
    if dur == 0 and pkt > 5:
        return 0.65, "Zero-duration high-packet flow (possible scan)"
    pps = pkt / dur if dur > 0 else 0
    if pps > 500:
        return 0.70, f"Very high packet rate ({pps:.0f} pps)"
    if sess >= 20 and is_auth:
        return 0.80, f"Very high session count ({sess}) on auth port"
    if rst_r > 0.5:
        return 0.72, f"Very high RST ratio ({rst_r:.2f}) — repeated connection failures"
    return 0.10, "Normal"


# ── Public API ────────────────────────────────────────────────────────────────

def train_and_score(flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Fit Isolation Forest on the provided flows and return per-flow anomaly scores.

    Returns list of dicts:
      {
        "flow":          <original flow dict>,
        "anomaly_score": float  (0.0 = normal, 1.0 = most anomalous),
        "anomaly_label": "ANOMALOUS" | "SUSPICIOUS" | "NORMAL",
        "reason":        str,
        "algorithm":     "IsolationForest" | "Heuristic",
      }
    """
    if not flows:
        return []

    if not _SKLEARN_AVAILABLE or len(flows) < 5:
        results = []
        for f in flows:
            score, reason = _heuristic_score(f)
            label = "ANOMALOUS" if score > 0.7 else "SUSPICIOUS" if score > 0.4 else "NORMAL"
            results.append({
                "flow":          f,
                "anomaly_score": round(score, 4),
                "anomaly_label": label,
                "reason":        reason,
                "algorithm":     "Heuristic",
            })
        return results

    # ── Build feature matrix ─────────────────────────────────────────────────
    feature_matrix = [_extract_features(f) for f in flows]
    X = np.array(feature_matrix, dtype=float)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    # ── Scale to [0, 1] ──────────────────────────────────────────────────────
    scaler   = MinMaxScaler()
    X_scaled = scaler.fit_transform(X)

    # ── Train Isolation Forest ───────────────────────────────────────────────
    iso = IsolationForest(
        n_estimators=200,
        contamination=0.10,
        random_state=42,
    )
    iso.fit(X_scaled)

    raw_scores  = iso.decision_function(X_scaled)   # negative = anomalous
    predictions = iso.predict(X_scaled)              # -1 = anomaly, 1 = normal

    # ── Normalise to [0, 1] where 1 = most anomalous ──────────────────────
    min_s, max_s = raw_scores.min(), raw_scores.max()
    span         = max_s - min_s if max_s != min_s else 1.0
    norm_scores  = [(max_s - s) / span for s in raw_scores]

    results = []
    for i, f in enumerate(flows):
        score = round(float(norm_scores[i]), 4)
        pred  = int(predictions[i])

        if pred == -1 and score > 0.7:
            label  = "ANOMALOUS"
            reason = _explain_anomaly(feature_matrix[i], X_scaled[i])
        elif pred == -1:
            label  = "SUSPICIOUS"
            reason = _explain_anomaly(feature_matrix[i], X_scaled[i])
        else:
            label  = "NORMAL"
            reason = "Consistent with baseline traffic patterns"

        results.append({
            "flow":          f,
            "anomaly_score": score,
            "anomaly_label": label,
            "reason":        reason,
            "algorithm":     "IsolationForest",
        })

    results.sort(key=lambda x: x["anomaly_score"], reverse=True)
    return results


def _explain_anomaly(features: List[float], scaled: List[float]) -> str:
    """Generate a human-readable explanation for why a flow is anomalous."""
    names = [
        "packet count", "bytes", "duration", "dst port",
        "pps", "bps", "avg pkt size", "ephemeral src", "well known dst",
        "rst ratio", "session count", "auth port",
    ]
    top_idx  = int(max(range(len(scaled)), key=lambda i: scaled[i]))
    top_name = names[top_idx] if top_idx < len(names) else "feature"
    val      = features[top_idx] if top_idx < len(features) else 0

    explanations = {
        "packet count":   f"Unusually high packet count ({val:.0f} pkts)",
        "bytes":          f"Unusually large data transfer ({val / 1_048_576:.1f} MB)",
        "duration":       f"Unusually long session ({val:.0f}s)",
        "pps":            f"Very high packet rate ({val:.0f} pkt/s)",
        "bps":            f"Very high throughput ({val / 1000:.0f} KB/s)",
        "avg pkt size":   f"Unusual average packet size ({val:.0f} B)",
        "dst port":       f"Unusual destination port ({val:.0f})",
        "ephemeral src":  "Ephemeral source port (client-initiated connection)",
        "well known dst": "Well-known service port targeted",
        "rst ratio":      f"High TCP RST ratio ({val:.2f}) — repeated connection failures (possible brute force)",
        "session count":  f"High sub-session count ({val:.0f}) — many repeated connection attempts",
        "auth port":      "Flow targets a known authentication service port",
    }
    return explanations.get(top_name, f"High anomaly signal on: {top_name}")


def get_summary(scored_flows: List[Dict]) -> Dict:
    """Return aggregate anomaly statistics."""
    if not scored_flows:
        return {"total": 0, "anomalous": 0, "suspicious": 0, "normal": 0,
                "mean_score": 0.0, "algorithm": "—"}

    labels = [f["anomaly_label"] for f in scored_flows]
    scores = [f["anomaly_score"] for f in scored_flows]
    algo   = scored_flows[0].get("algorithm", "Unknown")
    return {
        "total":      len(scored_flows),
        "anomalous":  labels.count("ANOMALOUS"),
        "suspicious": labels.count("SUSPICIOUS"),
        "normal":     labels.count("NORMAL"),
        "mean_score": round(sum(scores) / len(scores), 4),
        "max_score":  round(max(scores), 4),
        "algorithm":  algo,
    }
