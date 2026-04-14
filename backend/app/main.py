from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import ingest, stats, flows, detection, payload, timeline, report
from app.api.routes import dns, http, geoip, ai, pdf, anomaly

app = FastAPI(
    title="PCAP Manager API",
    description="Network Forensics & Attack Detection — MSc Cybersecurity Platform",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:5174"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest.router,    prefix="/api/ingest",    tags=["Ingestion"])
app.include_router(stats.router,     prefix="/api/stats",     tags=["Statistics"])
app.include_router(flows.router,     prefix="/api/flows",     tags=["Flows"])
app.include_router(detection.router, prefix="/api/detection", tags=["Detection"])
app.include_router(payload.router,   prefix="/api/payload",   tags=["Payload"])
app.include_router(timeline.router,  prefix="/api/timeline",  tags=["Timeline"])
app.include_router(report.router,    prefix="/api/report",    tags=["Report"])
app.include_router(dns.router,       prefix="/api/dns",       tags=["DNS"])
app.include_router(http.router,      prefix="/api/http",      tags=["HTTP"])
app.include_router(geoip.router,     prefix="/api/geoip",     tags=["GeoIP"])
app.include_router(ai.router,        prefix="/api/ai",        tags=["AI"])
app.include_router(pdf.router,       prefix="/api/pdf",       tags=["PDF"])
app.include_router(anomaly.router,   prefix="/api/anomaly",   tags=["Anomaly"])

@app.get("/")
def root():
    return {"message": "PCAP Manager API is running", "version": "3.0.0"}
