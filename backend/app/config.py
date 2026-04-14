from pathlib import Path

BASE_DIR   = Path(__file__).resolve().parent.parent
UPLOAD_DIR = BASE_DIR / "app" / "storage" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

MAX_FILE_SIZE_MB    = 100
ALLOWED_EXTENSIONS  = {".pcap", ".pcapng"}
APP_VERSION         = "1.0.0"
