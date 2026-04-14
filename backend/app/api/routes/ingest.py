from fastapi          import APIRouter, UploadFile, File, HTTPException
from app.core.hasher      import compute_hashes
from app.core.pcap_reader import validate_pcap, validate_magic, load_packets, get_packet_summary
from app.config           import UPLOAD_DIR, MAX_FILE_SIZE_MB
import uuid, shutil, os, json
from datetime import datetime, timezone
from pathlib  import Path

router    = APIRouter()
CASE_DB   = UPLOAD_DIR.parent / "cases.json"   # simple flat-file case store

def _load_cases() -> dict:
    if CASE_DB.exists():
        return json.loads(CASE_DB.read_text())
    return {}

def _save_cases(db: dict):
    CASE_DB.write_text(json.dumps(db, indent=2))

@router.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):
    # 1. Extension check
    if not validate_pcap(file.filename):
        raise HTTPException(400, "Only .pcap and .pcapng files are allowed.")

    # 2. Save to temp path
    case_id   = str(uuid.uuid4())
    save_path = UPLOAD_DIR / f"{case_id}_{file.filename}"

    with open(save_path, "wb") as buf:
        shutil.copyfileobj(file.file, buf)

    # 3. Size check
    size_bytes = os.path.getsize(save_path)
    if size_bytes > MAX_FILE_SIZE_MB * 1024 * 1024:
        save_path.unlink()
        raise HTTPException(400, f"File exceeds {MAX_FILE_SIZE_MB} MB limit.")

    # 4. Magic byte validation
    if not validate_magic(str(save_path)):
        save_path.unlink()
        raise HTTPException(400, "File magic bytes do not match pcap/pcapng format.")

    # 5. Hash
    hashes = compute_hashes(str(save_path))

    # 6. Parse
    try:
        packets = load_packets(str(save_path))
    except ValueError as e:
        save_path.unlink()
        raise HTTPException(400, str(e))

    summary = get_packet_summary(packets)

    # 7. Store case metadata
    ingestion_time = datetime.now(timezone.utc).isoformat()
    case_record = {
        "case_id":        case_id,
        "filename":       file.filename,
        "file_size":      size_bytes,
        "save_path":      str(save_path),
        "hashes":         hashes,
        "summary":        summary,
        "ingestion_time": ingestion_time,
        "analyst":        "analyst",
        "notes":          "",
    }
    db = _load_cases()
    db[case_id] = case_record
    _save_cases(db)

    return case_record

@router.get("/cases")
def list_cases():
    return list(_load_cases().values())

@router.get("/cases/{case_id}")
def get_case(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    return db[case_id]


@router.patch("/cases/{case_id}/notes")
def update_notes(case_id: str, body: dict):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    db[case_id]["notes"]   = body.get("notes", "")
    db[case_id]["analyst"] = body.get("analyst", db[case_id].get("analyst", "analyst"))
    _save_cases(db)
    return {"case_id": case_id, "notes": db[case_id]["notes"], "analyst": db[case_id]["analyst"]}


@router.get("/cases/{case_id}/verify")
def verify_integrity(case_id: str):
    """
    Re-hash the stored PCAP file and compare against the ingestion-time hashes.
    Returns integrity_ok=True only if BOTH md5 and sha256 still match exactly.
    This detects any post-ingestion tampering of the evidence file on disk.
    """
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")

    case       = db[case_id]
    save_path  = case.get("save_path", "")
    stored     = case.get("hashes", {})

    if not os.path.exists(save_path):
        return {
            "case_id":      case_id,
            "integrity_ok": False,
            "reason":       "Evidence file missing from disk — cannot verify.",
            "stored":       stored,
            "current":      {},
        }

    current = compute_hashes(save_path)

    md5_ok    = current.get("md5")    == stored.get("md5")
    sha256_ok = current.get("sha256") == stored.get("sha256")
    ok        = md5_ok and sha256_ok

    reason = "Hash values match ingestion-time fingerprint. Evidence is forensically sound." if ok else (
        "HASH MISMATCH — evidence file has been modified since ingestion. Chain of custody broken."
    )

    return {
        "case_id":      case_id,
        "integrity_ok": ok,
        "md5_ok":       md5_ok,
        "sha256_ok":    sha256_ok,
        "reason":       reason,
        "stored":       stored,
        "current":      current,
    }


@router.delete("/cases/{case_id}")
def delete_case(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    # Remove the stored PCAP file
    import os
    from app.core.result_cache import invalidate as cache_invalidate
    save_path = db[case_id].get("save_path")
    if save_path and os.path.exists(save_path):
        os.remove(save_path)
    cache_invalidate(case_id)   # purge all cached analysis results
    del db[case_id]
    _save_cases(db)
    return {"deleted": case_id}
