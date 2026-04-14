# PCAP Manager

PCAP Manager is a network forensics and attack-detection web application that ingests PCAP/PCAPNG files, reconstructs flows and timelines, extracts payloads, runs detection logic (including hooks for AI-assisted analysis), and generates reports and statistics via a REST API with a React frontend.

**Quick Links**
- Backend entry: [backend/app/main.py](backend/app/main.py)
- Config: [backend/app/config.py](backend/app/config.py)
- API routes: [backend/app/api/routes](backend/app/api/routes)
- Core processors: [backend/app/core](backend/app/core)
- Frontend entry: [frontend/src/main.jsx](frontend/src/main.jsx)

**Features**
- Ingest PCAP/PCAPNG uploads and store them locally.
- Reconstruct network flows and metadata.
- Inspect payloads for artifacts and extract payload data.
- Rule-based and AI-assisted detection pipeline.
- Build event timelines and summary statistics.
- Generate reports (PDF) and expose REST endpoints for UI/automation.

**Tech stack**
- Backend: Python, FastAPI, Uvicorn, Pydantic, SQLAlchemy, aiofiles
- Packet libraries: scapy, dpkt
- Reporting: reportlab
- Frontend: React (Vite), Axios, react-dropzone, react-router, Recharts
- Dev tools: Vite (frontend), uvicorn (backend)

See `[backend/requirements.txt](backend/requirements.txt)` and `[frontend/package.json](frontend/package.json)` for exact dependencies.

**Quickstart (development)**

Prerequisites
- Python 3.10+ (or compatible), Node.js 18+ (or compatible), npm or yarn

Backend
1. Create and activate a virtual environment (recommended):
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
2. Run the API:
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```
3. Open API docs: http://localhost:8000/docs

Notes:
- CORS is configured in [backend/app/main.py](backend/app/main.py) for local frontend dev (localhost:5173).
- Uploaded PCAPs are stored under [backend/app/storage/uploads](backend/app/storage/uploads).

Frontend
1. Install and start the dev server:
```bash
cd frontend
npm install
npm run dev
```
2. Vite will print the local dev URL (usually http://localhost:5173).

Development tips
- Run backend and frontend in separate terminals during development.
- If uploads fail due to CORS, ensure the backend is running and that `allow_origins` in [backend/app/main.py](backend/app/main.py) includes the frontend origin.
- For large PCAP files consider running analysis in background workers (not implemented yet).

**Project layout (high level)**
- `backend/app/main.py` — FastAPI application entry
- `backend/app/config.py` — local paths and limits
- `backend/app/api/routes/*` — REST routes for ingest, flows, detection, payload, timeline, report
- `backend/app/core/*` — core processing modules (pcap_reader, flow_builder, detection_engine, etc.)
- `backend/app/storage/uploads` — sample uploaded PCAPs and storage
- `frontend/src` — React UI code (pages, components, services)

**Missing / recommended improvements**
- Authentication & RBAC (OAuth2 / JWT)
- Background workers for heavy/long-running PCAP analyses (Celery/RQ)
- Database persistence + migrations (Postgres + Alembic)
- Containerization (Docker + docker-compose) and CI (GitHub Actions)
- Streaming / chunked upload support for very large PCAPs
- Tests (unit and integration) and linting checks in CI
- Production-ready configuration and secrets management (.env handling)

**Next steps / helpful tasks**
- Add a `Dockerfile` and `docker-compose.yml` for local dev and simple deployments.
- Add basic unit tests for `pcap_reader`, `flow_builder`, and API endpoints.
- Add CI pipeline to run tests and linters.

**Contributing**
- Open an issue or a PR with a clear description of the change. Follow repository conventions.

**License**
- No license file included in this repository. Add one if you plan to publish or share.

If you want, I can also: (A) add Docker/compose files, (B) add a minimal GitHub Actions CI, or (C) add basic unit tests and a Makefile. Tell me which and I'll scaffold it.
