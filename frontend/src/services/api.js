import axios from "axios";

const BASE = "http://localhost:8000/api";
const api  = axios.create({ baseURL: BASE });

export const uploadPcap    = (file) => {
  const form = new FormData();
  form.append("file", file);
  return api.post("/ingest/upload", form, {
    headers: { "Content-Type": "multipart/form-data" },
  });
};

export const getCases      = ()         => api.get("/ingest/cases");
export const getCase       = (id)       => api.get(`/ingest/cases/${id}`);
export const updateNotes   = (id, body) => api.patch(`/ingest/cases/${id}/notes`, body);
export const deleteCase    = (id)       => api.delete(`/ingest/cases/${id}`);
export const verifyIntegrity = (id)     => api.get(`/ingest/cases/${id}/verify`);
export const getStats      = (id)       => api.get(`/stats/${id}`);
export const getFlows      = (id)       => api.get(`/flows/${id}`);
export const getDetections = (id)       => api.get(`/detection/${id}`);
export const getPayload    = (id)       => api.get(`/payload/${id}`);
export const getTimeline   = (id)       => api.get(`/timeline/${id}`);
export const getReport     = (id)       => api.get(`/report/${id}`);
export const getDns        = (id)       => api.get(`/dns/${id}`);
export const getHttp       = (id)       => api.get(`/http/${id}`);
export const getGeoip      = (id)       => api.get(`/geoip/${id}`);
export const getAiAnalysis = (id)       => api.get(`/ai/${id}`);
export const getAnomaly    = (id)       => api.get(`/anomaly/${id}`);
export const getPdfUrl     = (id)       => `${BASE}/pdf/${id}`;

