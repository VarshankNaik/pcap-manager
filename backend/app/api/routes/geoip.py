import logging
from fastapi import APIRouter, HTTPException
from app.core.pcap_reader  import load_packets
from app.core.stats_engine import compute_stats
from app.core.geoip        import get_top_ips_geo
from app.api.routes.ingest import _load_cases
from app.core.result_cache import get as cache_get, set as cache_set

log    = logging.getLogger(__name__)
router = APIRouter()

@router.get("/{case_id}")
def get_geoip(case_id: str):
    db = _load_cases()
    if case_id not in db:
        raise HTTPException(404, "Case not found.")
    cached = cache_get(case_id, "geoip")
    if cached and "geo_data" in cached:
        return cached
    try:
        packets  = load_packets(db[case_id]["save_path"])
        stats    = compute_stats(packets)
        enriched = get_top_ips_geo(stats)
        result   = {"case_id": case_id, "geo_data": enriched}
        cache_set(case_id, "geoip", result)
        return result
    except Exception as e:
        log.exception("GeoIP enrichment failed for case %s: %s", case_id, e)
        raise HTTPException(500, f"GeoIP error: {e}")
