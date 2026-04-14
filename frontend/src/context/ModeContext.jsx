import { createContext, useContext, useState } from "react";
// Global React Context to manage and share case-related analysis data across all components
const ModeContext = createContext();

export function ModeProvider({ children }) {
  const [caseId,   setCaseId]   = useState(null);
  const [caseInfo, setCaseInfo] = useState(null);

  const [statsData,    setStatsData]    = useState(null);
  const [flowsData,    setFlowsData]    = useState(null);
  const [alertsData,   setAlertsData]   = useState(null);
  const [payloadData,  setPayloadData]  = useState(null);
  const [timelineData, setTimelineData] = useState(null);
  const [reportData,   setReportData]   = useState(null);
  const [dnsData,      setDnsData]      = useState(null);
  const [httpData,     setHttpData]     = useState(null);
  const [geoipData,    setGeoipData]    = useState(null);
  const [aiData,       setAiData]       = useState(null);
  const [anomalyData,  setAnomalyData]  = useState(null);


  const reset = () => {
    setCaseId(null); setCaseInfo(null);
    setStatsData(null); setFlowsData(null); setAlertsData(null);
    setPayloadData(null); setTimelineData(null); setReportData(null);
    setDnsData(null); setHttpData(null); setGeoipData(null);
    setAiData(null); setAnomalyData(null);
  };

  return (
    <ModeContext.Provider value={{
      caseId, setCaseId, caseInfo, setCaseInfo,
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
      reset,
    }}>
      {children}
    </ModeContext.Provider>
  );
}

export function useMode() { return useContext(ModeContext); }
