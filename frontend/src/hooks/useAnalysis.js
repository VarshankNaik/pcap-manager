import { useState, useCallback } from "react";
import { useMode } from "../context/ModeContext";
import {
  getStats, getFlows, getDetections, getPayload,
  getTimeline, getReport, getDns, getHttp, getGeoip,
  getAiAnalysis, getAnomaly,
} from "../services/api";

// Validate that cached data actually has the expected response key.
// Prevents stale wrong-format data from blocking a fresh fetch.
const validators = {
  // keys must match the actual top-level field returned by each backend route
  stats:    d => d && "stats"            in d,
  flows:    d => d && "flows"            in d,
  alerts:   d => d && "alerts"           in d,
  payload:  d => d && "payload_analysis" in d,  // backend: {"payload_analysis": ...}
  timeline: d => d && "timeline"         in d,
  report:   d => d && "hashes"           in d,  // report has many keys, 'hashes' is reliable
  dns:      d => d && "dns_analysis"     in d,
  http:     d => d && "http_analysis"    in d,
  geoip:    d => d && "geo_data"         in d,
  ai:       d => d && ("narrative"       in d || "ai_enabled" in d),
  anomaly:  d => d && "scored_flows"     in d,
};

// Custom hook to fetch, cache, and manage loading/error states for all analysis data using shared context
export function useAnalysis() {
  const {
    caseId,
    statsData,    setStatsData,
    flowsData,    setFlowsData,
    alertsData,   setAlertsData,
    payloadData,  setPayloadData,
    timelineData, setTimelineData,
    reportData,   setReportData,
    dnsData,      setDnsData,
    httpData,     setHttpData,
    geoipData,    setGeoipData,
    aiData,       setAiData,
    anomalyData,  setAnomalyData,
  } = useMode();

  const [loading, setLoading] = useState({});
  const [errors,  setErrors]  = useState({});

  const fetch = useCallback(async (key, apiFn, setter, stored) => {
    // Only trust cached data if it passes structural validation
    const validate = validators[key] || (d => d != null);
    if (validate(stored)) return stored;
    if (!caseId) return null;
    setLoading(l => ({ ...l, [key]: true }));
    setErrors(e  => ({ ...e, [key]: null }));
    try {
      const res = await apiFn(caseId);
      setter(res.data);
      return res.data;
    } catch (e) {
      setErrors(err => ({ ...err, [key]: e.response?.data?.detail || "Failed to load." }));
      return null;
    } finally {
      setLoading(l => ({ ...l, [key]: false }));
    }
  }, [caseId]);

  return {
    loading, errors,
    fetchStats:    () => fetch("stats",    getStats,      setStatsData,    statsData),
    fetchFlows:    () => fetch("flows",    getFlows,      setFlowsData,    flowsData),
    fetchAlerts:   () => fetch("alerts",   getDetections, setAlertsData,   alertsData),
    fetchPayload:  () => fetch("payload",  getPayload,    setPayloadData,  payloadData),
    fetchTimeline: () => fetch("timeline", getTimeline,   setTimelineData, timelineData),
    fetchReport:   () => fetch("report",   getReport,     setReportData,   reportData),
    fetchDns:      () => fetch("dns",      getDns,        setDnsData,      dnsData),
    fetchHttp:     () => fetch("http",     getHttp,       setHttpData,     httpData),
    fetchGeoip:    () => fetch("geoip",    getGeoip,      setGeoipData,    geoipData),
    fetchAi:       () => fetch("ai",       getAiAnalysis, setAiData,       aiData),
    fetchAnomaly:  () => fetch("anomaly",  getAnomaly,    setAnomalyData,  anomalyData),
    statsData, flowsData, alertsData, payloadData,
    timelineData, reportData, dnsData, httpData, geoipData, aiData, anomalyData,
  };
}
