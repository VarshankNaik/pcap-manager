"""
Result Cache
════════════
In-memory + disk cache for computed analysis results per case.

Why this matters:
  Every API tab click currently re-runs Scapy rdpcap() + full analysis
  from scratch.  For a 100k-packet capture this means 5-15 seconds per
  tab.  This module caches results keyed by (case_id, analysis_type),
  eliminating redundant computation after the first call.

Architecture:
  L1: _mem_cache   — Python dict in process memory (sub-millisecond reads)
  L2: .cache/ dir  — JSON files next to cases.json (survives restarts)

Invalidation:
  Cache is invalidated when a case is deleted (DELETE /ingest/cases/{id}).
  Call invalidate(case_id) from the delete route.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

from app.config import UPLOAD_DIR

# ── Storage paths ─────────────────────────────────────────────────────────────
_CACHE_DIR = UPLOAD_DIR.parent / "cache"
_CACHE_DIR.mkdir(parents=True, exist_ok=True)

# ── L1: in-process memory cache ───────────────────────────────────────────────
_mem_cache: dict[str, tuple[float, Any]] = {}   # key → (stored_at, data)


def _mem_key(case_id: str, analysis: str) -> str:
    return f"{case_id}:{analysis}"


def _disk_path(case_id: str, analysis: str) -> Path:
    return _CACHE_DIR / f"{case_id}_{analysis}.json"


# ── Public API ────────────────────────────────────────────────────────────────

def get(case_id: str, analysis: str) -> Optional[Any]:
    """
    Return cached result or None.
    Checks L1 (memory) first, then L2 (disk).
    """
    key = _mem_key(case_id, analysis)

    # L1 hit
    if key in _mem_cache:
        return _mem_cache[key][1]

    # L2 hit — load disk cache into L1
    path = _disk_path(case_id, analysis)
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            _mem_cache[key] = (time.time(), data)
            return data
        except Exception:
            path.unlink(missing_ok=True)   # corrupt cache → delete

    return None


def set(case_id: str, analysis: str, data: Any) -> None:
    """Store result in both memory (L1) and disk (L2)."""
    key  = _mem_key(case_id, analysis)
    path = _disk_path(case_id, analysis)

    _mem_cache[key] = (time.time(), data)

    try:
        path.write_text(json.dumps(data, default=str), encoding="utf-8")
    except Exception:
        pass   # disk write failure is non-fatal; L1 still works


def invalidate(case_id: str) -> None:
    """Remove all cached results for a case (call on DELETE)."""
    # L1
    to_remove = [k for k in _mem_cache if k.startswith(f"{case_id}:")]
    for k in to_remove:
        del _mem_cache[k]

    # L2
    for path in _CACHE_DIR.glob(f"{case_id}_*.json"):
        path.unlink(missing_ok=True)


def cache_size() -> dict:
    """Return cache statistics (for debug/monitoring)."""
    return {
        "l1_entries": len(_mem_cache),
        "l2_files":   len(list(_CACHE_DIR.glob("*.json"))),
        "l2_dir":     str(_CACHE_DIR),
    }
