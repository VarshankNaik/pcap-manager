import { useState, useEffect, useCallback, useRef } from "react";
import { useMode }      from "../context/ModeContext";
import { useAnalysis }  from "../hooks/useAnalysis";
import UploadZone       from "../components/shared/UploadZone";
import TabNetworkGraph  from "../components/forensic/NetworkGraph";
import { updateNotes, getPdfUrl, verifyIntegrity } from "../services/api";

/* ══ helpers ════════════════════════════════════════════════════════ */
const PH = ({ title, actions=[] }) => (
  <div style={{ display:"flex",alignItems:"center",justifyContent:"space-between",padding:"12px 22px",borderBottom:"1px solid var(--border)",background:"var(--surface2)" }}>
    <div style={{ fontFamily:"var(--font-mono)",fontSize:"13px",letterSpacing:"2px",textTransform:"uppercase",color:"var(--text)",display:"flex",alignItems:"center",gap:"10px" }}>
      <span className="blink" style={{ width:"6px",height:"6px",background:"var(--accent)",display:"inline-block",borderRadius:"50%" }} />
      {title}
    </div>
    {actions.length > 0 && (
      <div style={{ display:"flex",gap:"8px" }}>
        {actions.map(a=>(
          <span key={a.label||a} onClick={a.fn||undefined} style={{ fontFamily:"var(--font-mono)",fontSize:"12px",letterSpacing:"1px",color:a.color||"var(--muted)",cursor:"pointer",padding:"5px 12px",border:`1px solid ${a.color||"var(--border)"}`,transition:"all 0.2s",borderRadius:"var(--radius)" }}
            onMouseEnter={e=>{e.target.style.color=a.color||"var(--accent)";e.target.style.borderColor=a.color||"var(--accent)";}}
            onMouseLeave={e=>{e.target.style.color=a.color||"var(--muted)";e.target.style.borderColor=a.color||"var(--border)";}}>{a.label||a}</span>
        ))}
      </div>
    )}
  </div>
);

const Spinner = ({ label="Loading..." }) => (
  <div style={{ textAlign:"center",padding:"60px",fontFamily:"var(--font-body)",fontSize:"16px",color:"var(--muted)" }}>
    <div style={{ width:"32px",height:"32px",border:"2px solid var(--border2)",borderTopColor:"var(--accent)",borderRadius:"50%",animation:"spin 0.8s linear infinite",margin:"0 auto 16px" }}/>
    {label}
  </div>
);

const NoData = () => (
  <div style={{ padding:"36px",fontFamily:"var(--font-body)",fontSize:"15px",color:"var(--muted)" }}>
    Upload a PCAP file first to see data here.
  </div>
);

const fmtBytes = b => b>1048576 ? `${(b/1048576).toFixed(2)} MB` : `${(b/1024).toFixed(1)} KB`;
const fmtTs    = ts => ts ? new Date(ts*1000).toISOString().replace("T"," ").slice(0,19)+" UTC" : "—";
const round2   = n  => Math.round(n*100)/100;

/* ── JSON export helper ── */
const downloadJson = (data, name) => {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type:"application/json" });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement("a");
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
};

/* ══ TAB: FILE INTAKE ════════════════════════════════════════════════ */
const TabUpload = ({ onUpload }) => {
  const { caseInfo } = useMode();
  return (
    <div style={{ display:"flex",flexDirection:"column",gap:"24px",padding:"28px", fontFamily:"var(--font-body)" }}>
      <div style={{ border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden" }}>
        <PH title="PCAP FILE INTAKE" />
        <div style={{ padding:"24px" }}><UploadZone onSuccess={onUpload} accentColor="var(--accent)" /></div>
      </div>

      {caseInfo && (
        <>
          <div style={{ border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden" }}>
            <PH title="CASE METADATA" />
            <div style={{ padding:"24px" }}>
              <div style={{ display:"grid",gridTemplateColumns:"1fr 1fr",gap:"1px",background:"var(--border)" }}>
                {[
                  ["CASE ID",       caseInfo.case_id,                                     "var(--text)"],
                  ["ANALYST",       caseInfo.analyst||"analyst",                          "var(--text)"],
                  ["FILE NAME",     caseInfo.filename,                                    "var(--text)"],
                  ["FILE SIZE",     fmtBytes(caseInfo.file_size),                         "var(--text)"],
                  ["TOTAL PACKETS", caseInfo.summary?.total_packets?.toLocaleString(),    "var(--text)"],
                  ["INGESTION TIME",caseInfo.ingestion_time?.slice(0,19).replace("T"," ")+' UTC',"var(--green)"],
                ].map(([label,value,color])=>(
                  <div key={label} style={{ background:"var(--surface)",padding:"14px 20px" }}>
                    <div style={{ fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",textTransform:"uppercase",marginBottom:"4px" }}>{label}</div>
                    <div style={{ fontFamily:"var(--font-mono)",fontSize:"13px",color }}>{value}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div style={{ border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden" }}>
            <PH title="PROCESSING LOG" />
            <div style={{ background:"#020509",fontFamily:"var(--font-mono)",fontSize:"11px",padding:"16px 20px",lineHeight:2,color:"var(--muted)" }}>
              <div><span style={{color:"var(--accent)"}}>$</span> Received: <span style={{color:"var(--text)"}}>{caseInfo.filename}</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> Magic byte validation... <span style={{color:"var(--green)"}}>OK</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> MD5:    <span style={{color:"var(--green)"}}>{caseInfo.hashes?.md5}</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> SHA256: <span style={{color:"var(--green)"}}>{caseInfo.hashes?.sha256?.slice(0,32)}...</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> Case ID: <span style={{color:"var(--green)"}}>{caseInfo.case_id}</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> Packets indexed: <span style={{color:"var(--green)"}}>{caseInfo.summary?.total_packets?.toLocaleString()}</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> Detection engine: <span style={{color:"var(--green)"}}>ARMED</span></div>
              <div><span style={{color:"var(--accent)"}}>$</span> Status: <span style={{color:"var(--green)"}}>READY ✓</span></div>
              <div><span style={{color:"var(--accent)"}}>$ </span><span style={{display:"inline-block",width:"8px",height:"13px",background:"var(--accent)",verticalAlign:"bottom",animation:"blink 1s step-end infinite"}}/></div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

/* ══ TAB: HASHES ═════════════════════════════════════════════════════ */
const TabHashes = () => {
  const { caseInfo, caseId } = useMode();
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState(null);

  const runVerify = async () => {
    if (!caseId) return;
    setVerifying(true);
    setVerifyResult(null);
    try {
      const res = await verifyIntegrity(caseId);
      setVerifyResult(res.data);
    } catch (e) {
      setVerifyResult({ integrity_ok: false, reason: "Verification request failed. Backend error.", stored: {}, current: {} });
    }
    setVerifying(false);
  };

  if (!caseInfo) return <NoData />;

  const ok      = verifyResult?.integrity_ok;
  const banner  = ok === true  ? { color:"var(--green)", border:"var(--green)", bg:"rgba(0,255,136,0.04)", icon:"■", title:"FILE INTEGRITY: CONFIRMED" }
               : ok === false ? { color:"var(--red)",   border:"var(--red)",   bg:"rgba(255,51,85,0.06)", icon:"⚠", title:"FILE INTEGRITY: COMPROMISED" }
               : null;

  return (
    <div style={{padding:"28px",display:"flex",flexDirection:"column",gap:"24px"}}>
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="CRYPTOGRAPHIC HASH VERIFICATION" />
        <div style={{padding:"24px"}}>

          {/* Ingestion-time stored hashes */}
          <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"3px",color:"var(--muted)",marginBottom:"12px",textTransform:"uppercase"}}>Ingestion-time fingerprints (reference)</div>
          {[["MD5 DIGEST", caseInfo.hashes?.md5], ["SHA-256 DIGEST", caseInfo.hashes?.sha256]].map(([label, val]) => (
            <div key={label} style={{background:"var(--bg)",border:"1px solid var(--border)",padding:"16px 20px",marginBottom:"10px"}}>
              <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",marginBottom:"6px"}}>{label}</div>
              <div style={{fontFamily:"var(--font-mono)",fontSize:"12px",color:"var(--accent)",wordBreak:"break-all"}}>{val || "—"}</div>
            </div>
          ))}

          {/* Verify button */}
          <div style={{marginTop:"20px",display:"flex",alignItems:"center",gap:"14px"}}>
            <button
              id="btn-verify-integrity"
              onClick={runVerify}
              disabled={verifying}
              style={{fontFamily:"var(--font-mono)",fontSize:"11px",letterSpacing:"2px",padding:"10px 22px",
                border:"1px solid var(--accent)",background:"var(--accent-dim)",color:"var(--accent)",
                cursor:verifying?"wait":"pointer",opacity:verifying?0.6:1,transition:"all 0.2s"}}
            >
              {verifying ? "Hashing…" : "Run Integrity Check"}
            </button>
            <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)"}}>
              Re-hashes evidence file on disk and compares to ingestion fingerprint
            </span>
          </div>

          {/* Live comparison result */}
          {verifyResult && (
            <div style={{marginTop:"20px"}}>

              {/* Per-algorithm comparison rows */}
              {[
                ["MD5",    verifyResult.md5_ok,    verifyResult.stored?.md5,    verifyResult.current?.md5],
                ["SHA-256",verifyResult.sha256_ok, verifyResult.stored?.sha256, verifyResult.current?.sha256],
              ].map(([algo, match, stored, current]) => (
                <div key={algo} style={{background:"var(--bg)",border:`1px solid ${match?"var(--green)":"var(--red)"}`,
                  padding:"14px 18px",marginBottom:"10px"}}>
                  <div style={{display:"flex",alignItems:"center",gap:"10px",marginBottom:"8px"}}>
                    <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"2px",color:"var(--muted)",width:"60px"}}>{algo}</span>
                    <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",fontWeight:700,
                      color:match?"var(--green)":"var(--red)",padding:"2px 8px",
                      border:`1px solid ${match?"var(--green)":"var(--red)"}`,
                      background:match?"rgba(0,255,136,0.08)":"rgba(255,51,85,0.08)"}}>
                      {match ? "✓ MATCH" : "✗ MISMATCH"}
                    </span>
                  </div>
                  <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",color:"var(--muted)",marginBottom:"2px"}}>STORED</div>
                  <div style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--accent)",wordBreak:"break-all",marginBottom:"6px"}}>{stored||"—"}</div>
                  <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",color:"var(--muted)",marginBottom:"2px"}}>CURRENT (re-hashed now)</div>
                  <div style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:match?"var(--green)":"var(--red)",wordBreak:"break-all"}}>{current||"—"}</div>
                </div>
              ))}

              {/* Overall banner */}
              {banner && (
                <div style={{marginTop:"8px",padding:"16px",border:`1px solid ${banner.border}`,background:banner.bg}}>
                  <div style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:banner.color,letterSpacing:"2px",marginBottom:"6px"}}>
                    {banner.icon} {banner.title}
                  </div>
                  <p style={{fontSize:"13px",color:"var(--muted)",margin:0}}>{verifyResult.reason}</p>
                </div>
              )}
            </div>
          )}

        </div>
      </div>
    </div>
  );
};

/* ══ TAB: CUSTODY ════════════════════════════════════════════════════ */
const TabCustody = () => {
  const { caseInfo, caseId } = useMode();
  const [notes,    setNotes]   = useState(caseInfo?.notes || "");
  const [analyst,  setAnalyst] = useState(caseInfo?.analyst || "analyst");
  const [saving,   setSaving]  = useState(false);
  const [saved,    setSaved]   = useState(false);

  const save = async () => {
    if (!caseId) return;
    setSaving(true);
    try { await updateNotes(caseId, { notes, analyst }); setSaved(true); setTimeout(()=>setSaved(false), 2000); }
    catch {}
    setSaving(false);
  };

  if (!caseInfo) return <NoData />;
  const ts  = caseInfo.ingestion_time?.slice(0,19).replace("T"," ")+" UTC";
  const log = [
    [ts, "File ingested into system",                         analyst],
    [ts, "Hash verification completed (MD5 + SHA-256)",       "SYSTEM"],
    [ts, `Case ID ${caseInfo.case_id} assigned`,              "SYSTEM"],
    [ts, `${caseInfo.summary?.total_packets} packets indexed`,"SYSTEM"],
    [ts, "Detection rules executed",                          "SYSTEM"],
    [ts, "ML anomaly engine queued",                          "SYSTEM"],
  ];

  return (
    <div style={{padding:"28px",display:"flex",flexDirection:"column",gap:"24px"}}>
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="CHAIN OF CUSTODY LOG" />
        <div style={{padding:"24px"}}>
          {log.map(([time,action,actor],i)=>(
            <div key={i} style={{display:"flex",gap:"16px",padding:"12px 0",borderBottom:"1px solid var(--border)",fontSize:"13px"}}>
              <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",width:"190px",flexShrink:0}}>{time}</div>
              <div><div style={{color:"var(--text)"}}>{action}</div><div style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--accent)"}}>{actor}</div></div>
            </div>
          ))}
        </div>
      </div>

      {/* Analyst Notes */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="ANALYST NOTES" />
        <div style={{padding:"24px"}}>
          <div style={{marginBottom:"12px",display:"flex",gap:"12px"}}>
            <div style={{flex:1}}>
              <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",marginBottom:"6px"}}>ANALYST ID</div>
              <input value={analyst} onChange={e=>setAnalyst(e.target.value)}
                style={{width:"100%",background:"var(--bg)",border:"1px solid var(--border2)",color:"var(--text)",fontFamily:"var(--font-mono)",fontSize:"12px",padding:"10px 14px",outline:"none"}}
                onFocus={e=>e.target.style.borderColor="var(--accent)"}
                onBlur={e=>e.target.style.borderColor="var(--border2)"}
              />
            </div>
          </div>
          <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",marginBottom:"6px"}}>CASE NOTES</div>
          <textarea value={notes} onChange={e=>setNotes(e.target.value)} rows={6}
            placeholder="Enter analyst observations, IOCs, next steps…"
            style={{width:"100%",background:"var(--bg)",border:"1px solid var(--border2)",color:"var(--text)",fontFamily:"var(--font-mono)",fontSize:"12px",padding:"12px 14px",outline:"none",resize:"vertical",lineHeight:1.8}}
            onFocus={e=>e.target.style.borderColor="var(--accent)"}
            onBlur={e=>e.target.style.borderColor="var(--border2)"}
          />
          <div style={{marginTop:"12px",display:"flex",alignItems:"center",gap:"12px"}}>
            <button onClick={save} disabled={saving}
              style={{fontFamily:"var(--font-mono)",fontSize:"11px",letterSpacing:"2px",padding:"8px 20px",border:"1px solid var(--accent)",background:"var(--accent-dim)",color:"var(--accent)",cursor:"pointer",opacity:saving?0.6:1}}>
              {saving ? "SAVING…" : "SAVE NOTES"}
            </button>
            {saved && <span style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--green)"}}>✓ SAVED</span>}
          </div>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: STATS ════════════════════════════════════════════════════ */
const TabStats = ({ onViewAlerts, onViewAi }) => {
  const { fetchStats, statsData, loading } = useAnalysis();
  const { alertsData, payloadData } = useMode();
  useEffect(() => { fetchStats(); }, []);
  if (loading.stats) return <Spinner />;
  if (!statsData) return <NoData />;
  const s     = statsData.stats;
  const proto = s.protocol_distribution || {};
  const total = Object.values(proto).reduce((a,b)=>a+b,0)||1;
  const COLORS = {TCP:"var(--accent)",UDP:"var(--orange)",ICMP:"var(--yellow)",DNS:"#b48cff",HTTP:"var(--green)",OTHER:"var(--muted)"};

  // Threat Intelligence Score
  const alerts        = alertsData?.alerts || [];
  const highAlerts    = alerts.filter(a => a.severity === "HIGH").length;
  const medAlerts     = alerts.filter(a => a.severity === "MEDIUM").length;
  const entMaxEntropy = payloadData?.payload_analysis?.entropy_analysis?.max_entropy || 0;
  const hasHighEnt    = entMaxEntropy >= 7.2;
  const threatScore   = Math.min(100, highAlerts * 25 + medAlerts * 10 + (hasHighEnt ? 15 : 0));
  const threatLevel   = threatScore >= 75 ? "CRITICAL" : threatScore >= 40 ? "HIGH" : threatScore >= 15 ? "MEDIUM" : "LOW";
  const threatColor   = threatScore >= 75 ? "var(--red)" : threatScore >= 40 ? "var(--orange)" : threatScore >= 15 ? "var(--yellow)" : "var(--green)";

  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>

      {/* ── Threat Intelligence Scorecard ── */}
      <div style={{border:`1px solid ${threatColor}`,background:"var(--surface)",overflow:"hidden"}}>
        <div style={{display:"flex",alignItems:"center",justifyContent:"space-between",padding:"14px 22px",borderBottom:"1px solid var(--border)",background:"var(--surface2)"}}>
          <div style={{fontFamily:"var(--font-mono)",fontSize:"11px",letterSpacing:"3px",textTransform:"uppercase",color:threatColor,display:"flex",alignItems:"center",gap:"10px"}}>
            <span className="blink" style={{width:"6px",height:"6px",background:threatColor,boxShadow:`0 0 8px ${threatColor}`,display:"inline-block"}} />
            THREAT INTELLIGENCE SCORECARD
          </div>
          <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"2px",padding:"4px 12px",color:threatColor,border:`1px solid ${threatColor}`,background:`${threatColor}15`}}>{threatLevel} THREAT LEVEL</span>
        </div>
        <div style={{padding:"20px 22px"}}>
          <div style={{display:"grid",gridTemplateColumns:"1fr auto",gap:"24px",alignItems:"center"}}>
            <div>
              {/* Threat score bar */}
              <div style={{display:"flex",alignItems:"center",gap:"14px",marginBottom:"16px"}}>
                <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)",width:"90px",flexShrink:0}}>Threat score</div>
                <div style={{flex:1,background:"var(--muted2)",borderRadius:"2px",height:"6px",position:"relative",overflow:"hidden"}}>
                  <div style={{position:"absolute",inset:0,width:`${threatScore}%`,background:threatColor,transition:"width 1s ease",borderRadius:"2px"}} />
                </div>
                <div style={{fontFamily:"var(--font-body)",fontSize:"20px",fontWeight:700,color:threatColor,minWidth:"40px",textAlign:"right",letterSpacing:"-0.02em"}}>{threatScore}</div>
              </div>
              {/* Indicators */}
              <div style={{display:"flex",flexWrap:"wrap",gap:"8px"}}>
                {[
                  [highAlerts, `HIGH alerts`, "var(--red)"],
                  [medAlerts,  `MEDIUM alerts`, "var(--orange)"],
                  [hasHighEnt ? "Yes" : "No", "High-entropy payloads", hasHighEnt ? "var(--red)" : "var(--green)"],
                  [alerts.length, "Total alerts", "var(--accent)"],
                ].map(([val, label, c]) => (
                  <div key={label} style={{display:"flex",alignItems:"center",gap:"7px",padding:"5px 12px",background:`${c}10`,border:`1px solid ${c}30`,borderRadius:"var(--radius)"}}>
                    <span style={{fontFamily:"var(--font-body)",fontSize:"15px",fontWeight:700,color:c}}>{val}</span>
                    <span style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)"}}>{label}</span>
                  </div>
                ))}
              </div>
            </div>
            {/* MITRE tactic summary */}
            <div style={{display:"flex",flexDirection:"column",gap:"6px",minWidth:"160px"}}>
              <div style={{fontFamily:"var(--font-body)",fontSize:"12px",fontWeight:600,color:"var(--muted)",marginBottom:"4px"}}>MITRE ATT&CK Tactics</div>
              {alerts.reduce((acc, a) => {
                const t = a.mitre_tactic; if (t && !acc.includes(t)) acc.push(t); return acc;
              }, []).slice(0,5).map(tactic => {
                const tacticColors = { Discovery:"#b48cff", "Credential Access":"var(--red)", Impact:"var(--orange)", Exfiltration:"var(--yellow)", "Command and Control":"#ff7eb6", Execution:"var(--orange)" };
                const c = tacticColors[tactic] || "var(--muted)";
                return (
                  <div key={tactic} style={{fontFamily:"var(--font-mono)",fontSize:"9px",padding:"3px 8px",color:c,border:`1px solid ${c}`,background:`${c}10`,letterSpacing:"1px"}}>{tactic.toUpperCase()}</div>
                );
              })}
              {alerts.length === 0 && <div style={{fontFamily:"var(--font-mono)",fontSize:"9px",color:"var(--green)",letterSpacing:"1px"}}>✓ NO THREATS</div>}
            </div>
          </div>
          {/* Quick nav buttons */}
          <div style={{display:"flex",gap:"10px",marginTop:"14px",paddingTop:"14px",borderTop:"1px solid var(--border)"}}>
            {onViewAlerts && <button onClick={onViewAlerts} style={{fontFamily:"var(--font-body)",fontSize:"13px",padding:"6px 14px",border:"1px solid var(--red)",background:"rgba(224,82,82,0.08)",color:"var(--red)",cursor:"pointer",borderRadius:"var(--radius)"}}>
              View Alerts
            </button>}
            {onViewAi && <button onClick={onViewAi} style={{fontFamily:"var(--font-body)",fontSize:"13px",padding:"6px 14px",border:"1px solid var(--purple)",background:"rgba(155,127,212,0.08)",color:"var(--purple)",cursor:"pointer",borderRadius:"var(--radius)"}}>
              ML Analysis
            </button>}
          </div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"1px",background:"var(--border)"}}>
        {[
          [Object.values(proto).reduce((a,b)=>a+b,0).toLocaleString(),"Total Packets"],
          [s.top_source_ips?.length||0,"Unique Src IPs"],
          [fmtBytes(s.total_bytes||0),"Total Bytes"],
          [Object.keys(proto).length,"Protocols"],
        ].map(([n,l])=>(
          <div key={l} style={{background:"var(--surface)",padding:"24px 20px",textAlign:"center",position:"relative",overflow:"hidden"}}>
            <div style={{position:"absolute",bottom:0,left:0,right:0,height:"2px",background:"var(--accent)",opacity:0.3}}/>
            <div style={{fontFamily:"var(--font-body)",fontSize:"22px",fontWeight:700,color:"var(--accent)",lineHeight:1,marginBottom:"6px",letterSpacing:"-0.02em"}}>{n}</div>
            <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)",textTransform:"uppercase",letterSpacing:"0.04em"}}>{l}</div>
          </div>
        ))}
      </div>
      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:"24px"}}>
        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="PROTOCOL DISTRIBUTION" />
          <div style={{padding:"24px",display:"flex",flexDirection:"column",gap:"12px"}}>
            {Object.entries(proto).sort((a,b)=>b[1]-a[1]).map(([name,count])=>{
              const pct = ((count/total)*100).toFixed(1);
              const c   = COLORS[name]||"var(--muted)";
              return (
                <div key={name} style={{display:"flex",alignItems:"center",gap:"12px"}}>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--text)",width:"50px",letterSpacing:"1px"}}>{name}</span>
                  <div style={{flex:1,height:"6px",background:"var(--muted2)",position:"relative",overflow:"hidden",borderRadius:"2px"}}>
                    <div style={{height:"100%",width:`${pct}%`,background:c,boxShadow:`0 0 8px ${c}`,transition:"width 1s ease"}}/>
                  </div>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--muted)",width:"38px",textAlign:"right"}}>{pct}%</span>
                </div>
              );
            })}
          </div>
        </div>
        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="TOP SOURCE IPs" />
          <table style={{width:"100%",borderCollapse:"collapse"}}>
            <thead><tr>{["#","IP ADDRESS","PACKETS","SHARE"].map(h=>(
              <th key={h} style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",textAlign:"left",padding:"10px 14px",borderBottom:"1px solid var(--border)"}}>{h}</th>
            ))}</tr></thead>
            <tbody>
              {(s.top_source_ips||[]).slice(0,8).map(([ip,count],i)=>{
                const max = s.top_source_ips[0]?.[1]||1;
                return (
                  <tr key={ip}>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 14px",color:"var(--muted2)",borderBottom:"1px solid var(--border)"}}>{String(i+1).padStart(2,"0")}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 14px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{ip}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 14px",borderBottom:"1px solid var(--border)"}}>{count.toLocaleString()}</td>
                    <td style={{padding:"8px 14px",borderBottom:"1px solid var(--border)"}}><div style={{height:"4px",width:`${(count/max)*100}%`,background:"var(--accent)",opacity:0.6,borderRadius:"2px"}}/></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: FLOWS ══════════════════════════════════════════════════════ */
const TabFlows = () => {
  const { fetchFlows, flowsData, loading } = useAnalysis();
  const { caseInfo } = useMode();
  useEffect(() => { fetchFlows(); }, []);
  if (loading.flows) return <Spinner />;
  if (!flowsData) return <NoData />;
  const flows = flowsData.flows || [];
  return (
    <div style={{padding:"28px"}}>
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title={`FLOW / SESSION TABLE  (${flows.length} flows)`}
          actions={[{label:"JSON EXPORT", fn:()=>downloadJson(flowsData,`flows_${caseInfo?.case_id?.slice(0,8)}.json`)}]} />
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse",minWidth:"900px"}}>
            <thead><tr style={{background:"var(--surface2)"}}>
              {["#","SRC IP","DST IP","D.PORT","SERVICE","PROTO","PKTS","SESS","BYTES","DURATION","FLAGS"].map(h=>(
                <th key={h} style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",textAlign:"left",padding:"10px 12px",borderBottom:"1px solid var(--border)"}}>{h}</th>
              ))}
            </tr></thead>
            <tbody>
              {flows.slice(0,100).map((f,i)=>{
                const rst    = f.flags_seen?.RST || 0;
                const total  = f.packet_count || 1;
                const rstPct = Math.round((rst/total)*100);
                const rstCol = rstPct>30?"var(--red)":rstPct>10?"var(--orange)":"var(--muted2)";
                const pc     = f.protocol==="TCP"?"var(--accent)":"var(--orange)";
                const svcCol = f.service_name?"var(--yellow)":"var(--muted2)";
                return (
                  <tr key={i} style={{transition:"background 0.15s"}}
                    onMouseEnter={e=>e.currentTarget.style.background="rgba(0,212,255,0.02)"}
                    onMouseLeave={e=>e.currentTarget.style.background="transparent"}>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"8px 12px",color:"var(--muted2)",borderBottom:"1px solid var(--border)"}}>{String(i+1).padStart(3,"0")}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{f.src_ip}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{f.dst_ip}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",borderBottom:"1px solid var(--border)"}}>{f.dst_port}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"8px 12px",borderBottom:"1px solid var(--border)",color:svcCol}}>{f.service_name||"—"}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",borderBottom:"1px solid var(--border)"}}>
                      <span style={{padding:"2px 6px",fontSize:"10px",fontWeight:700,background:`${pc}20`,color:pc,border:`1px solid ${pc}`}}>{f.protocol}</span>
                    </td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",borderBottom:"1px solid var(--border)"}}>{f.packet_count}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",borderBottom:"1px solid var(--border)",color:f.session_count>5?"var(--orange)":"var(--text)"}}>{f.session_count||1}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",borderBottom:"1px solid var(--border)"}}>{fmtBytes(f.bytes_transferred)}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"8px 12px",borderBottom:"1px solid var(--border)"}}>{f.duration_seconds}s</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"9px",padding:"8px 12px",borderBottom:"1px solid var(--border)",color:rstCol}} title={`RST:${rst} SYN:${f.flags_seen?.SYN||0} FIN:${f.flags_seen?.FIN||0}`}>
                      {rstPct>0?`RST:${rstPct}%`:"—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {flows.length>100&&<div style={{padding:"10px 18px",borderTop:"1px solid var(--border)",fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)"}}>Showing 100 of {flows.length} flows</div>}
      </div>
    </div>
  );
};

/* ══ TAB: ALERTS ═════════════════════════════════════════════════════ */
const TabAlerts = () => {
  const { fetchAlerts, alertsData, loading } = useAnalysis();
  const [expandedIdx, setExpandedIdx] = useState(null);
  useEffect(() => { fetchAlerts(); }, []);
  if (loading.alerts) return <Spinner />;
  if (!alertsData) return <NoData />;
  const alerts = alertsData.alerts || [];
  const sevMap = { HIGH:"var(--red)", MEDIUM:"var(--orange)", LOW:"var(--yellow)" };
  const tacticColors = {
    Discovery:"#b48cff",
    "Credential Access":"var(--red)",
    Impact:"var(--orange)",
    Exfiltration:"var(--yellow)",
    "Command and Control":"#ff7eb6",
    Execution:"var(--orange)",
    Unknown:"var(--muted2)",
  };

  // Group alerts by tactic for the tactic summary row
  const tacticCounts = alerts.reduce((acc, a) => {
    const t = a.mitre_tactic || "Unknown";
    acc[t] = (acc[t] || 0) + 1;
    return acc;
  }, {});

  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>

      {/* ── Summary scorecards ── */}
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"1px",background:"var(--border)"}}>
        {[
          [alerts.filter(a=>a.severity==="HIGH").length,   "HIGH",   "var(--red)"],
          [alerts.filter(a=>a.severity==="MEDIUM").length, "MEDIUM", "var(--orange)"],
          [alerts.filter(a=>a.severity==="LOW").length,    "LOW",    "var(--yellow)"],
          [alerts.length,                                  "TOTAL",  "var(--accent)"],
        ].map(([n,l,c])=>(
          <div key={l} style={{background:"var(--surface)",padding:"20px",textAlign:"center",position:"relative",overflow:"hidden"}}>
            <div style={{position:"absolute",bottom:0,left:0,right:0,height:"2px",background:c,opacity:0.3}}/>
            <div style={{fontFamily:"var(--font-body)",fontSize:"26px",fontWeight:700,color:c,lineHeight:1,marginBottom:"6px",letterSpacing:"-0.02em"}}>{n}</div>
            <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)",letterSpacing:"0.04em"}}>{l}</div>
          </div>
        ))}
      </div>

      {/* ── Tactic breakdown pills ── */}
      {Object.keys(tacticCounts).length > 0 && (
        <div style={{display:"flex",gap:"10px",flexWrap:"wrap",padding:"14px 18px",border:"1px solid var(--border)",background:"var(--surface)"}}>
          <span style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",alignSelf:"center",marginRight:"6px"}}>TACTICS:</span>
          {Object.entries(tacticCounts).map(([tactic, cnt]) => {
            const c = tacticColors[tactic] || "var(--muted2)";
            return (
              <span key={tactic} style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"1px",padding:"3px 10px",color:c,border:`1px solid ${c}`,background:`${c}15`}}>
                {tactic.toUpperCase()} ({cnt})
              </span>
            );
          })}
        </div>
      )}

      {alerts.length===0 ? (
        <div style={{textAlign:"center",padding:"60px",fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--green)",letterSpacing:"3px"}}>✓ NO THREATS DETECTED</div>
      ) : (
        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title={`ATTACK ALERTS + MITRE ATT&CK MAPPING  (${alerts.length} alerts)`} />
          <div style={{padding:"24px",display:"flex",flexDirection:"column",gap:"12px"}}>
            {alerts.map((a,i)=>{
              const c    = sevMap[a.severity]||"var(--muted)";
              const tc   = tacticColors[a.mitre_tactic]||"var(--muted2)";
              const svc  = a.evidence?.target_service;
              const isExpanded = expandedIdx === i;
              // service badge colour
              const svcColor = {SSH:"var(--accent)",FTP:"var(--green)",RDP:"var(--red)",SMB:"var(--orange)",HTTP:"var(--yellow)",HTTPS:"var(--yellow)",MySQL:"#b48cff",PostgreSQL:"#b48cff",MSSQL:"#b48cff",RDP:"var(--red)"}[svc] || "var(--muted)";
              return (
                <div key={i} style={{border:`1px solid ${isExpanded ? c : "var(--border)"}`,background:"var(--surface2)",overflow:"hidden",transition:"border-color 0.2s"}}>
                  {/* ── Alert header ── */}
                  <div
                    onClick={() => setExpandedIdx(isExpanded ? null : i)}
                    style={{display:"flex",alignItems:"center",gap:"12px",padding:"12px 18px",borderBottom:`1px solid ${isExpanded?c:"var(--border)"}`,flexWrap:"wrap",cursor:"pointer",transition:"background 0.15s"}}
                    onMouseEnter={e => e.currentTarget.style.background="rgba(255,255,255,0.02)"}
                    onMouseLeave={e => e.currentTarget.style.background="transparent"}
                  >
                    {/* severity dot */}
                    <div style={{width:"7px",height:"7px",background:c,borderRadius:"50%",flexShrink:0}}/>
                    {/* rule name */}
                    <div style={{fontFamily:"var(--font-body)",fontSize:"14px",fontWeight:600,flex:1}}>{a.rule}</div>
                    {/* service badge (SSH / FTP / RDP etc.) */}
                    {svc && (
                      <span style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"2px 8px",color:svcColor,border:`1px solid ${svcColor}`,background:`${svcColor}15`,fontWeight:600,borderRadius:"var(--radius)"}}>
                        {svc}
                      </span>
                    )}
                    {/* severity badge */}
                    <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"1px",padding:"2px 8px",color:c,border:`1px solid ${c}`,background:`${c}15`}}>{a.severity}</span>
                    {/* MITRE badge */}
                    {a.mitre_technique_id && (
                      <a href={a.mitre_url} target="_blank" rel="noreferrer"
                        onClick={e => e.stopPropagation()}
                        style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"2px 8px",color:tc,border:`1px solid ${tc}`,background:`${tc}15`,textDecoration:"none",cursor:"pointer"}}
                        title={a.mitre_description}>
                        {a.mitre_technique_id} · {a.mitre_tactic}
                      </a>
                    )}
                    {/* expand chevron */}
                    <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted2)",transition:"transform 0.2s",transform:isExpanded?"rotate(180deg)":"none"}}>▼</span>
                  </div>

                  {/* ── Collapsed summary ── */}
                  {!isExpanded && (
                    <div style={{padding:"10px 18px",fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--muted)",lineHeight:1.7}}>
                      {a.evidence?.source_ip && <span style={{marginRight:"16px"}}>SRC: <span style={{color:"var(--accent)"}}>{a.evidence.source_ip}</span></span>}
                      {a.evidence?.target_ip && <span style={{marginRight:"16px"}}>DST: <span style={{color:"var(--accent)"}}>{a.evidence.target_ip}</span></span>}
                      {a.evidence?.connection_attempts && <span style={{marginRight:"16px"}}>ATTEMPTS: <span style={{color:c}}>{a.evidence.connection_attempts}</span></span>}
                      {a.evidence?.port_count && <span style={{marginRight:"16px"}}>PORTS: <span style={{color:c}}>{a.evidence.port_count}</span></span>}
                      {a.evidence?.rate_syn_per_sec != null && <span style={{marginRight:"16px"}}>RATE: <span style={{color:"var(--yellow)"}}>{a.evidence.rate_syn_per_sec} SYN/s</span></span>}
                      {a.evidence?.unique_targets && <span style={{marginRight:"16px"}}>TARGETS: <span style={{color:c}}>{a.evidence.unique_targets}</span></span>}
                      <span style={{color:"var(--muted2)",fontSize:"9px"}}>▸ click to expand</span>
                    </div>
                  )}

                  {/* ── Expanded detail ── */}
                  {isExpanded && (
                    <div style={{padding:"14px 18px"}}>
                      {/* Evidence grid */}
                      <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fill,minmax(220px,1fr))",gap:"8px",marginBottom:"12px"}}>
                        {Object.entries(a.evidence||{}).map(([k,v]) => (
                          <div key={k} style={{background:"var(--bg)",border:"1px solid var(--border)",padding:"8px 12px"}}>
                            <div style={{fontFamily:"var(--font-mono)",fontSize:"8px",letterSpacing:"1px",color:"var(--muted2)",marginBottom:"3px",textTransform:"uppercase"}}>{k.replace(/_/g," ")}</div>
                            <div style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--text)",wordBreak:"break-all"}}>
                              {Array.isArray(v)
                                ? <span style={{color:"var(--muted)"}}>[{v.slice(0,8).join(", ")}{v.length>8?` …+${v.length-8}`:""  }]</span>
                                : typeof v === "boolean" ? (v ? <span style={{color:"var(--green)"}}>✓ YES</span> : <span style={{color:"var(--muted)"}}>✗ NO</span>)
                                : <span style={{color:c}}>{String(v)}</span>
                              }
                            </div>
                          </div>
                        ))}
                      </div>
                      {/* Explanation */}
                      <div style={{fontSize:"13px",color:"var(--muted)",lineHeight:1.6,padding:"8px 12px",background:"rgba(0,0,0,0.2)",borderLeft:`2px solid ${c}`,marginBottom:"10px"}}>{a.explanation}</div>
                      {/* MITRE row */}
                      {a.mitre_technique_name && (
                        <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted2)",lineHeight:2}}>
                          ↗ <span style={{color:tc,fontWeight:700}}>{a.mitre_technique_id}</span> · {a.mitre_technique_name} · Tactic: <span style={{color:tc}}>{a.mitre_tactic}</span> ({a.mitre_tactic_id})
                          <br/><a href={a.mitre_url} target="_blank" rel="noreferrer" style={{color:"var(--muted2)"}}>{a.mitre_url}</a>
                          <br/><span style={{fontSize:"11px",color:"var(--muted)",fontFamily:"inherit"}}>{a.mitre_description}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};

/* ══ TAB: TIMELINE ═══════════════════════════════════════════════════ */
const TabTimeline = () => {
  const { fetchTimeline, timelineData, loading } = useAnalysis();
  const { caseInfo } = useMode();
  useEffect(() => { fetchTimeline(); }, []);
  if (loading.timeline) return <Spinner />;
  if (!timelineData) return <NoData />;
  const events = timelineData.timeline || [];
  const dotColor = ev => ev.event.includes("Attack")||ev.event.includes("Flood")||ev.event.includes("Exfil")?"var(--red)":ev.event.includes("Peak")?"var(--yellow)":"var(--accent)";
  return (
    <div style={{padding:"28px"}}>
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="ATTACK TIMELINE" actions={[{label:"JSON EXPORT",fn:()=>downloadJson(timelineData,`timeline_${caseInfo?.case_id?.slice(0,8)}.json`)}]} />
        <div style={{padding:"24px"}}>
          <div style={{position:"relative"}}>
            <div style={{position:"absolute",left:"160px",top:0,bottom:0,width:"1px",background:"var(--border2)"}}/>
            {events.map((ev,i)=>{
              const c = dotColor(ev);
              return (
                <div key={i} style={{display:"flex",alignItems:"flex-start",marginBottom:"20px",position:"relative"}}>
                  <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",width:"153px",textAlign:"right",paddingRight:"20px",paddingTop:"2px",flexShrink:0}}>{fmtTs(ev.timestamp)}</div>
                  <div style={{width:"10px",height:"10px",borderRadius:"50%",border:`2px solid ${c}`,background:c,boxShadow:`0 0 8px ${c}`,flexShrink:0,marginTop:"4px",position:"relative",zIndex:1,left:"-4px"}}/>
                  <div style={{paddingLeft:"20px",flex:1}}>
                    <div style={{fontSize:"13px",fontWeight:500,marginBottom:"4px",color:c==="var(--accent)"?"var(--text)":c}}>{ev.event}</div>
                    <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",lineHeight:1.6}}>{ev.detail}</div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: PAYLOAD ════════════════════════════════════════════════════ */
const TabPayload = () => {
  const { fetchPayload, payloadData, loading } = useAnalysis();
  useEffect(() => { fetchPayload(); }, []);
  if (loading.payload) return <Spinner />;
  if (!payloadData) return <NoData />;
  const p  = payloadData.payload_analysis || {};
  const ea = p.entropy_analysis || {};
  const kwColors = { password:"var(--red)",shell:"var(--orange)",cmd:"var(--orange)",login:"var(--green)",root:"var(--red)",admin:"var(--yellow)",base64:"var(--orange)",eval:"var(--red)" };
  const entropyColor = label => label==="VERY HIGH"?"var(--red)":label==="HIGH"?"var(--orange)":label==="MEDIUM"?"var(--yellow)":"var(--green)";
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>

      {/* Entropy Analysis Cards */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="SHANNON ENTROPY ANALYSIS  H(X) = −Σ p(x)·log₂(p(x))" />
        <div style={{padding:"24px"}}>
          <div style={{display:"grid",gridTemplateColumns:"repeat(5,1fr)",gap:"1px",background:"var(--border)",marginBottom:"20px"}}>
            {[
              [ea.total_analysed||0, "ANALYSED",   "var(--accent)"],
              [ea.very_high_count||0,"VERY HIGH",  "var(--red)"],
              [ea.high_count||0,     "HIGH",        "var(--orange)"],
              [ea.medium_count||0,   "MEDIUM",      "var(--yellow)"],
              [ea.low_count||0,      "LOW",         "var(--green)"],
            ].map(([n,l,c])=>(
              <div key={l} style={{background:"var(--surface)",padding:"16px",textAlign:"center"}}>
                <div style={{fontFamily:"var(--font-body)",fontSize:"20px",fontWeight:700,color:c,marginBottom:"4px",letterSpacing:"-0.02em"}}>{n}</div>
                <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)"}}>{l}</div>
              </div>
            ))}
          </div>
          <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:"16px",fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--muted)"}}>
            <div style={{padding:"12px 16px",background:"var(--bg)",border:"1px solid var(--border)"}}>
              Mean entropy: <span style={{color:"var(--accent)"}}>{ea.mean_entropy||0} bits</span>
            </div>
            <div style={{padding:"12px 16px",background:"var(--bg)",border:"1px solid var(--border)"}}>
              Max entropy:  <span style={{color:"var(--red)"}}>{ea.max_entropy||0} bits</span>
              {ea.max_entropy >= 7.2 && <span style={{color:"var(--red)",marginLeft:"8px"}}>⚠ ENCRYPTED?</span>}
            </div>
          </div>
        </div>
      </div>

      {/* High Entropy Packets */}
      {(p.high_entropy_packets||[]).length>0 && (
        <div style={{border:"1px solid var(--red)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title={`HIGH-ENTROPY PAYLOADS  (${p.high_entropy_packets.length} packets)`} />
          <div style={{padding:"20px",display:"flex",flexDirection:"column",gap:"8px"}}>
            {p.high_entropy_packets.slice(0,10).map((h,i)=>(
              <div key={i} style={{display:"flex",gap:"16px",padding:"10px 14px",background:"rgba(255,51,85,0.04)",border:"1px solid rgba(255,51,85,0.2)",fontFamily:"var(--font-mono)",fontSize:"11px",flexWrap:"wrap"}}>
                <span style={{color:"var(--accent)"}}>{h.src} → {h.dst}</span>
                <span style={{color:entropyColor(h.entropy_label),marginLeft:"auto"}}>{h.entropy} bits · {h.entropy_label}</span>
                <span style={{color:"var(--muted)"}}>{fmtBytes(h.payload_size)}</span>
                <span style={{color:"var(--red)"}}>{h.threat_hint}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Keyword Hits */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="PAYLOAD KEYWORD INSPECTION" />
        <div style={{padding:"24px"}}>
          <div style={{marginBottom:"16px",display:"flex",flexWrap:"wrap",gap:"8px"}}>
            {(p.keyword_hits||[]).flatMap(h=>h.hits||[]).reduce((acc,h)=>{
              const ex=acc.find(x=>x.kw===h.keyword); if(ex) ex.count++; else acc.push({kw:h.keyword,count:1}); return acc;
            },[]).map(({kw,count})=>(
              <span key={kw} style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"1px",padding:"4px 12px",border:`1px solid ${kwColors[kw]||"var(--muted2)"}`,color:kwColors[kw]||"var(--muted)",background:`${kwColors[kw]||"var(--muted)"}10`}}>
                {kw} ({count})
              </span>
            ))}
            {(p.keyword_hits||[]).length===0&&<span style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--green)"}}>✓ No suspicious keywords found</span>}
          </div>
          {p.keyword_hits?.slice(0,5).map((hit,i)=>(
            <div key={i} style={{background:"#020509",border:"1px solid var(--border)",padding:"10px 14px",fontFamily:"var(--font-mono)",fontSize:"10px",lineHeight:1.8,color:"var(--muted)",marginBottom:"8px"}}>
              <div style={{color:"var(--accent)",marginBottom:"4px"}}>Packet · {hit.src} → {hit.dst} · {fmtTs(hit.timestamp)}</div>
              {hit.hits?.map((h,j)=>(<div key={j}><span style={{color:kwColors[h.keyword]||"var(--orange)",fontWeight:700}}>{h.keyword}</span>: <span style={{color:"var(--text)"}}>{h.context}</span></div>))}
            </div>
          ))}
          <div style={{marginTop:"12px",padding:"10px 14px",border:"1px solid var(--border)",background:"var(--surface2)",fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)"}}>
            Payloads inspected: <span style={{color:"var(--text)"}}>{p.total_payloads||0}</span> &nbsp;·&nbsp;
            Keyword hits: <span style={{color:"var(--text)"}}>{(p.keyword_hits||[]).length}</span> &nbsp;·&nbsp;
            File transfers: <span style={{color:"var(--text)"}}>{(p.file_transfers||[]).length}</span>
          </div>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: DNS ════════════════════════════════════════════════════════ */
const TabDns = () => {
  const { fetchDns, dnsData, loading } = useAnalysis();
  const { caseInfo } = useMode();
  useEffect(() => { fetchDns(); }, []);
  if (loading.dns) return <Spinner label="ANALYSING DNS..." />;
  if (!dnsData) return <NoData />;
  const d = dnsData.dns_analysis || {};
  const susp = d.suspicious || [];
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"1px",background:"var(--border)"}}>
        {[
          [d.total_queries||0, "QUERIES", "var(--accent)"],
          [d.total_responses||0,"RESPONSES","var(--green)"],
          [d.unique_domains||0, "UNIQUE DOMAINS","var(--text)"],
          [d.suspicious_count||0,"SUSPICIOUS","var(--red)"],
        ].map(([n,l,c])=>(
          <div key={l} style={{background:"var(--surface)",padding:"20px",textAlign:"center"}}>
            <div style={{fontFamily:"var(--font-body)",fontSize:"22px",fontWeight:700,color:c,marginBottom:"4px",letterSpacing:"-0.02em"}}>{n}</div>
            <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)"}}>{l}</div>
          </div>
        ))}
      </div>

      {susp.length>0 && (
        <div style={{border:"1px solid var(--red)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title={`SUSPICIOUS DOMAINS — DGA / DNS TUNNEL HEURISTICS  (${susp.length} flagged)`} />
          <div style={{padding:"20px",display:"flex",flexDirection:"column",gap:"8px"}}>
            {susp.slice(0,15).map((q,i)=>(
              <div key={i} style={{display:"flex",gap:"16px",padding:"10px 14px",background:"rgba(255,51,85,0.04)",border:"1px solid rgba(255,51,85,0.2)",fontFamily:"var(--font-mono)",fontSize:"10px",flexWrap:"wrap",alignItems:"center"}}>
                <span style={{color:"var(--accent)",flexShrink:0}}>{q.src}</span>
                <span style={{color:"var(--red)",flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{q.query}</span>
                <span style={{color:"var(--muted)",flexShrink:0}}>type: {q.type}</span>
                {q.label_entropy > 0 && (
                  <span style={{color: q.label_entropy > 3.5 ? "var(--orange)" : "var(--muted)", flexShrink:0, padding:"1px 6px", border:`1px solid ${q.label_entropy > 3.5 ? "var(--orange)" : "var(--border)"}`, fontSize:"9px"}}>
                    H={q.label_entropy}b
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:"24px"}}>
        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="TOP QUERIED DOMAINS" />
          <div style={{padding:"20px",display:"flex",flexDirection:"column",gap:"8px"}}>
            {(d.top_queried||[]).map(([domain,count],i)=>{
              const max = d.top_queried[0]?.[1]||1;
              return (
                <div key={i} style={{display:"flex",gap:"10px",alignItems:"center"}}>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",width:"20px"}}>{i+1}</span>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--text)",flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{domain}</span>
                  <div style={{width:"80px",height:"4px",background:"var(--muted2)",borderRadius:"2px"}}>
                    <div style={{height:"100%",width:`${(count/max)*100}%`,background:"var(--accent)",borderRadius:"2px"}}/>
                  </div>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",width:"30px",textAlign:"right"}}>{count}</span>
                </div>
              );
            })}
          </div>
        </div>

        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="QUERY TYPE BREAKDOWN" />
          <div style={{padding:"20px",display:"flex",flexDirection:"column",gap:"10px"}}>
            {Object.entries(d.query_types||{}).sort((a,b)=>b[1]-a[1]).map(([type,count])=>{
              const total = Object.values(d.query_types).reduce((a,b)=>a+b,1);
              const pct   = ((count/total)*100).toFixed(1);
              return (
                <div key={type} style={{display:"flex",gap:"10px",alignItems:"center"}}>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--accent)",width:"40px"}}>{type}</span>
                  <div style={{flex:1,height:"5px",background:"var(--muted2)",borderRadius:"2px"}}>
                    <div style={{height:"100%",width:`${pct}%`,background:"var(--accent)",borderRadius:"2px"}}/>
                  </div>
                  <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",width:"36px",textAlign:"right"}}>{pct}%</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Recent Queries */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="RECENT DNS QUERIES" actions={[{label:"JSON EXPORT",fn:()=>downloadJson(dnsData,`dns_${caseInfo?.case_id?.slice(0,8)}.json`)}]} />
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse"}}>
            <thead><tr style={{background:"var(--surface2)"}}>{["TIMESTAMP","SRC","QUERY","TYPE","H(label)","⚠"].map(h=>(
              <th key={h} style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",textAlign:"left",padding:"8px 14px",borderBottom:"1px solid var(--border)"}}>{h}</th>
            ))}</tr></thead>
            <tbody>
              {(d.queries||[]).slice(0,30).map((q,i)=>(
                <tr key={i} onMouseEnter={e=>e.currentTarget.style.background="rgba(0,212,255,0.02)"} onMouseLeave={e=>e.currentTarget.style.background="transparent"}>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"9px",padding:"7px 14px",color:"var(--muted)",borderBottom:"1px solid var(--border)"}}>{fmtTs(q.timestamp)}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{q.src}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--text)",borderBottom:"1px solid var(--border)",maxWidth:"300px",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{q.query}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--muted)",borderBottom:"1px solid var(--border)"}}>{q.type}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"9px",padding:"7px 14px",borderBottom:"1px solid var(--border)",color: q.label_entropy > 3.5 ? "var(--orange)" : "var(--muted2)"}}>{q.label_entropy > 0 ? `${q.label_entropy}b` : "—"}</td>
                  <td style={{padding:"7px 14px",borderBottom:"1px solid var(--border)"}}>{q.suspicious?<span style={{color:"var(--red)",fontSize:"12px"}}>⚠</span>:null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: HTTP ═══════════════════════════════════════════════════════ */
const TabHttp = () => {
  const { fetchHttp, httpData, loading } = useAnalysis();
  useEffect(() => { fetchHttp(); }, []);
  if (loading.http) return <Spinner label="RECONSTRUCTING HTTP..." />;
  if (!httpData) return <NoData />;
  const h = httpData.http_analysis || {};
  const methods = (h.requests||[]).reduce((acc,r)=>{acc[r.method]=(acc[r.method]||0)+1;return acc;},{});
  const statColors = c => c>=500?"var(--red)":c>=400?"var(--orange)":c>=300?"var(--yellow)":"var(--green)";
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:"1px",background:"var(--border)"}}>
        {[
          [h.total_requests||0,  "HTTP REQUESTS","var(--accent)"],
          [h.total_responses||0, "RESPONSES",    "var(--green)"],
          [h.unique_hosts||0,    "UNIQUE HOSTS", "var(--text)"],
        ].map(([n,l,c])=>(
          <div key={l} style={{background:"var(--surface)",padding:"20px",textAlign:"center"}}>
            <div style={{fontFamily:"var(--font-body)",fontSize:"22px",fontWeight:700,color:c,marginBottom:"4px",letterSpacing:"-0.02em"}}>{n}</div>
            <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)"}}>{l}</div>
          </div>
        ))}
      </div>

      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:"24px"}}>
        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="HTTP METHODS" />
          <div style={{padding:"20px",display:"flex",flexDirection:"column",gap:"10px"}}>
            {Object.entries(methods).map(([m,cnt])=>(
              <div key={m} style={{display:"flex",gap:"10px",alignItems:"center"}}>
                <span style={{fontFamily:"var(--font-mono)",fontSize:"11px",fontWeight:700,color:"var(--accent)",width:"60px"}}>{m}</span>
                <div style={{flex:1,height:"5px",background:"var(--muted2)",borderRadius:"2px"}}>
                  <div style={{height:"100%",width:`${(cnt/Math.max(...Object.values(methods)))*100}%`,background:"var(--accent)",borderRadius:"2px"}}/>
                </div>
                <span style={{fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--muted)",width:"30px",textAlign:"right"}}>{cnt}</span>
              </div>
            ))}
          </div>
        </div>
        <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="TOP HOSTS" />
          <div style={{padding:"20px",display:"flex",flexDirection:"column",gap:"8px"}}>
            {(h.top_hosts||[]).slice(0,8).map(([host,cnt],i)=>(
              <div key={i} style={{display:"flex",gap:"10px",alignItems:"center"}}>
                <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--text)",flex:1,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{host}</span>
                <span style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)"}}>{cnt}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="HTTP REQUEST LOG" />
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse"}}>
            <thead><tr style={{background:"var(--surface2)"}}>{["METHOD","HOST","URI","STATUS","SIZE"].map(col=>(
              <th key={col} style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",textAlign:"left",padding:"8px 14px",borderBottom:"1px solid var(--border)"}}>{col}</th>
            ))}</tr></thead>
            <tbody>
              {(h.requests||[]).slice(0,30).map((req,i)=>(
                <tr key={i} onMouseEnter={e=>e.currentTarget.style.background="rgba(0,212,255,0.02)"} onMouseLeave={e=>e.currentTarget.style.background="transparent"}>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--accent)",borderBottom:"1px solid var(--border)",fontWeight:700}}>{req.method}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--text)",borderBottom:"1px solid var(--border)"}}>{req.host}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--muted)",borderBottom:"1px solid var(--border)",maxWidth:"220px",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{req.uri}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",borderBottom:"1px solid var(--border)",color:statColors(req.status_code)}}>{req.status_code||"—"}</td>
                  <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 14px",color:"var(--muted)",borderBottom:"1px solid var(--border)"}}>{req.content_length?fmtBytes(req.content_length):"—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: GEOIP (Canvas World Map) ══════════════════════════════════ */
const TabGeoip = () => {
  const { fetchGeoip, geoipData, loading } = useAnalysis();
  const canvasRef = useRef(null);
  useEffect(() => { fetchGeoip(); }, []);

  /* draw map whenever data arrives */
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !geoipData) return;
    const ips = geoipData.geo_data || [];
    const pub = ips.filter(g => !g.private);

    const W = canvas.clientWidth  || 900;
    const H = canvas.clientHeight || 340;
    canvas.width  = W;
    canvas.height = H;
    const ctx = canvas.getContext("2d");

    /* background */
    ctx.fillStyle = "#080c14";
    ctx.fillRect(0, 0, W, H);

    /* Equirectangular projection — full world */
    const toXY = (lat, lon) => ({
      x: ((lon + 180) / 360) * W,
      y: ((90  - lat)  / 180) * H,
    });

    /* ── Grid lines ── */
    ctx.strokeStyle = "#0d1e35";
    ctx.lineWidth   = 0.5;
    [-60,-30,0,30,60].forEach(lat => {
      const y = ((90 - lat) / 180) * H;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    });
    [-120,-60,0,60,120].forEach(lon => {
      const x = ((lon + 180) / 360) * W;
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    });
    /* equator */
    ctx.strokeStyle = "#162035";
    ctx.lineWidth   = 1;
    ctx.beginPath(); ctx.moveTo(0, H/2); ctx.lineTo(W, H/2); ctx.stroke();

    /* ── Continent fills (simplified polygons, equirectangular coords) ── */
    const poly = (coords, fill, stroke) => {
      ctx.beginPath();
      coords.forEach(([lat, lon], i) => {
        const { x, y } = toXY(lat, lon);
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      });
      ctx.closePath();
      if (fill)   { ctx.fillStyle = fill;     ctx.fill(); }
      if (stroke) { ctx.strokeStyle = stroke; ctx.lineWidth = 0.6; ctx.stroke(); }
    };

    const LAND_FILL   = "#0f1e32";
    const LAND_STROKE = "#1a2e48";

    /* North America */
    poly([[83,-168],[83,-50],[71,-50],[60,-136],[55,-130],[48,-124],[25,-117],[15,-92],[10,-77],[7,-77],[7,-79],[9,-83],[10,-85],[16,-92],[22,-106],[30,-117],[32,-118],[37,-122],[48,-124],[49,-124],[60,-140],[60,-141],[70,-141],[72,-130],[74,-114],[76,-85],[80,-68],[84,-68],[83,-168]], LAND_FILL, LAND_STROKE);
    /* Greenland */
    poly([[76,-73],[83,-45],[83,-17],[76,-18],[72,-24],[70,-27],[67,-34],[65,-37],[64,-42],[65,-53],[68,-56],[72,-56],[76,-57],[77,-63],[76,-73]], LAND_FILL, LAND_STROKE);
    /* South America */
    poly([[12,-72],[12,-67],[10,-63],[8,-60],[5,-52],[2,-51],[0,-50],[-3,-42],[-8,-35],[-10,-37],[-14,-39],[-22,-41],[-29,-50],[-33,-53],[-36,-57],[-42,-63],[-52,-70],[-54,-65],[-52,-58],[-46,-52],[-34,-53],[-28,-49],[-22,-44],[-16,-39],[-5,-35],[0,-49],[2,-51],[5,-52],[8,-60],[10,-63],[12,-67],[12,-72]], LAND_FILL, LAND_STROKE);
    /* Europe */
    poly([[71,28],[71,25],[69,18],[65,14],[58,5],[51,2],[44,-9],[36,-9],[36,5],[37,12],[38,14],[41,13],[45,12],[46,16],[48,17],[50,14],[54,10],[56,10],[58,11],[64,14],[67,15],[68,20],[71,28]], LAND_FILL, LAND_STROKE);
    /* Africa */
    poly([[37,10],[37,12],[30,32],[24,36],[15,42],[12,44],[11,43],[10,40],[8,34],[4,9],[4,2],[1,-1],[0,9],[-5,11],[-5,24],[-10,24],[-17,15],[-22,14],[-26,14],[-29,17],[-34,18],[-35,24],[-32,29],[-28,32],[-24,33],[-20,35],[-16,37],[-12,38],[-8,37],[-1,37],[6,39],[12,44],[15,42],[22,36],[30,32],[36,10],[37,10]], LAND_FILL, LAND_STROKE);
    /* Asia */
    poly([[70,30],[70,60],[68,80],[66,100],[60,140],[55,130],[53,141],[50,142],[45,150],[43,141],[38,140],[35,136],[32,125],[25,122],[22,114],[18,110],[10,104],[10,100],[5,103],[1,104],[-6,107],[-10,115],[-10,125],[-8,140],[0,142],[0,150],[-10,150],[-10,147],[-8,140],[-8,125],[-8,115],[-5,103],[1,104],[5,103],[10,100],[10,104],[2,104],[5,103],[18,110],[22,114],[25,122],[32,125],[35,136],[38,140],[43,141],[45,150],[45,136],[48,136],[50,142],[53,141],[55,130],[60,140],[66,100],[68,80],[70,60],[70,40],[65,32],[60,28],[55,32],[48,38],[44,42],[40,44],[36,36],[30,48],[25,56],[22,60],[20,58],[16,43],[15,42],[24,36],[30,32],[37,36],[42,36],[44,42],[48,38],[55,32],[60,30],[65,32],[70,30]], LAND_FILL, LAND_STROKE);
    /* Japan (simplified) */
    poly([[45,140],[42,140],[36,136],[34,130],[34,130],[36,136],[42,140],[45,140]], LAND_FILL, LAND_STROKE);
    /* Australia */
    poly([[-14,124],[-14,136],[-20,148],[-26,154],[-30,154],[-34,150],[-38,140],[-38,130],[-36,117],[-30,115],[-22,114],[-18,124],[-14,127],[-14,124]], LAND_FILL, LAND_STROKE);
    /* New Zealand (simplified) */
    poly([[-34,172],[-39,176],[-44,170],[-40,168],[-34,172]], LAND_FILL, LAND_STROKE);

    /* ── IP dots ── */
    pub.forEach(g => {
      const lat = parseFloat(g.lat), lon = parseFloat(g.lon);
      if (isNaN(lat) || isNaN(lon)) return;
      const { x, y } = toXY(lat, lon);

      /* outer pulse ring */
      const grad = ctx.createRadialGradient(x, y, 0, x, y, 10);
      grad.addColorStop(0, "rgba(224,82,82,0.5)");
      grad.addColorStop(1, "rgba(224,82,82,0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(x, y, 10, 0, Math.PI * 2);
      ctx.fill();

      /* solid dot */
      ctx.fillStyle   = "#e05252";
      ctx.strokeStyle = "#ff8080";
      ctx.lineWidth   = 1.2;
      ctx.beginPath();
      ctx.arc(x, y, 3.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    });
  }, [geoipData]);

  if (loading.geoip) return <Spinner label="Enriching IPs..." />;
  if (!geoipData) return <NoData />;

  const ips  = geoipData.geo_data || [];
  const pub  = ips.filter(g => !g.private);
  const priv = ips.filter(g =>  g.private);

  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:"1px",background:"var(--border)"}}>
        {[
          [ips.length,  "Total IPs",   "var(--accent)"],
          [pub.length,  "Public",      "var(--red)"],
          [priv.length, "Private/LAN", "var(--green)"],
        ].map(([n,l,c])=>(
          <div key={l} style={{background:"var(--surface)",padding:"20px",textAlign:"center"}}>
            <div style={{fontFamily:"var(--font-body)",fontSize:"22px",fontWeight:700,color:c,marginBottom:"4px",letterSpacing:"-0.02em"}}>{n}</div>
            <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)"}}>{l}</div>
          </div>
        ))}
      </div>

      {/* Canvas world map */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="GEOLOCATION MAP — IP ORIGIN PLOT" />
        <div style={{padding:"0",background:"#080c14"}}>
          <canvas
            ref={canvasRef}
            style={{width:"100%",height:"340px",display:"block"}}
          />
        </div>
        <div style={{padding:"8px 16px",fontFamily:"var(--font-mono)",fontSize:"11px",color:"var(--muted)",borderTop:"1px solid var(--border)"}}>
          Equirectangular projection &middot; Red dots = public IP origins &middot; {pub.length} addresses plotted
        </div>
      </div>

      {/* IP Table */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="IP GEOLOCATION TABLE" />
        <table style={{width:"100%",borderCollapse:"collapse"}}>
          <thead><tr style={{background:"var(--surface2)"}}>{["IP","Country","City","Organisation","Lat","Lon"].map(h=>(
            <th key={h} style={{fontFamily:"var(--font-body)",fontSize:"12px",fontWeight:600,color:"var(--muted)",textAlign:"left",padding:"10px 14px",borderBottom:"1px solid var(--border)",textTransform:"uppercase",letterSpacing:"0.04em"}}>{h}</th>
          ))}</tr></thead>
          <tbody>
            {ips.map((g,i)=>(
              <tr key={i} onMouseEnter={e=>e.currentTarget.style.background="rgba(76,155,248,0.03)"} onMouseLeave={e=>e.currentTarget.style.background="transparent"}>
                <td style={{fontFamily:"var(--font-mono)",fontSize:"13px",padding:"9px 14px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{g.ip}</td>
                <td style={{fontFamily:"var(--font-body)",fontSize:"13px",padding:"9px 14px",color:"var(--text)",borderBottom:"1px solid var(--border)"}}>{g.country||"—"}</td>
                <td style={{fontFamily:"var(--font-body)",fontSize:"13px",padding:"9px 14px",color:"var(--text-dim)",borderBottom:"1px solid var(--border)"}}>{g.city||"—"}</td>
                <td style={{fontFamily:"var(--font-mono)",fontSize:"12px",padding:"9px 14px",color:"var(--muted)",borderBottom:"1px solid var(--border)",maxWidth:"240px",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{g.org||"—"}</td>
                <td style={{fontFamily:"var(--font-mono)",fontSize:"12px",padding:"9px 14px",color:"var(--muted2)",borderBottom:"1px solid var(--border)"}}>{g.lat||"—"}</td>
                <td style={{fontFamily:"var(--font-mono)",fontSize:"12px",padding:"9px 14px",color:"var(--muted2)",borderBottom:"1px solid var(--border)"}}>{g.lon||"—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};


/* ══ TAB: AI / ANOMALY INTELLIGENCE ═════════════════════════════════ */
const TabAi = () => {
  const { fetchAnomaly, fetchAi, anomalyData, aiData, loading } = useAnalysis();
  const { caseInfo } = useMode();
  useEffect(() => { fetchAnomaly(); fetchAi(); }, []);
  const isLoading = loading.anomaly || loading.ai;
  if (isLoading) return <Spinner label="RUNNING ML ENGINE..." />;
  if (!anomalyData) return <NoData />;

  const summary     = anomalyData.summary || {};
  const scored      = anomalyData.scored_flows || [];
  const highEnt     = anomalyData.high_entropy_packets || [];
  const aiNarrative = aiData?.narrative || aiData?.analysis || "";
  const labelColor  = l => l==="ANOMALOUS"?"var(--red)":l==="SUSPICIOUS"?"var(--orange)":"var(--green)";

  return (
    <div style={{display:"flex",flexDirection:"column",gap:"24px",padding:"28px"}}>

      {/* Algorithm Badge */}
      <div style={{display:"flex",gap:"14px",alignItems:"center",padding:"14px 18px",border:"1px solid var(--border)",background:"var(--surface)",borderRadius:"var(--radius)"}}>
        <div style={{width:"36px",height:"36px",borderRadius:"8px",background:"rgba(155,127,212,0.12)",border:"1px solid rgba(155,127,212,0.3)",display:"grid",placeItems:"center",flexShrink:0}}>
          <svg width="18" height="18" viewBox="0 0 18 18" fill="none"><circle cx="9" cy="9" r="3" stroke="#9b7fd4" strokeWidth="1.5"/><circle cx="9" cy="3" r="1.5" stroke="#9b7fd4" strokeWidth="1.2"/><circle cx="9" cy="15" r="1.5" stroke="#9b7fd4" strokeWidth="1.2"/><circle cx="3" cy="9" r="1.5" stroke="#9b7fd4" strokeWidth="1.2"/><circle cx="15" cy="9" r="1.5" stroke="#9b7fd4" strokeWidth="1.2"/><path d="M9 6v-1M9 13v-1M6 9H5M14 9h-1" stroke="#9b7fd4" strokeWidth="1.2"/></svg>
        </div>
        <div>
          <div style={{fontFamily:"var(--font-body)",fontSize:"14px",fontWeight:600,color:"var(--purple)",marginBottom:"3px"}}>Algorithm: {summary.algorithm||"Isolation Forest"}</div>
          <div style={{fontFamily:"var(--font-body)",fontSize:"13px",color:"var(--muted)"}}>Unsupervised ML · No API key · Fully local · scikit-learn IsolationForest (contamination=10%)</div>
        </div>
        <div style={{marginLeft:"auto",fontFamily:"var(--font-mono)",fontSize:"12px",color:"var(--purple)",border:"1px solid var(--purple)",padding:"4px 12px",borderRadius:"var(--radius)"}}>active</div>
      </div>

      {/* Summary Cards */}
      <div style={{display:"grid",gridTemplateColumns:"repeat(5,1fr)",gap:"1px",background:"var(--border)"}}>
        {[
          [summary.total||0,      "TOTAL FLOWS",  "var(--accent)"],
          [summary.anomalous||0,  "ANOMALOUS",    "var(--red)"],
          [summary.suspicious||0, "SUSPICIOUS",   "var(--orange)"],
          [summary.normal||0,     "NORMAL",       "var(--green)"],
          [summary.mean_score!=null?round2(summary.mean_score):0, "MEAN SCORE","var(--text)"],
        ].map(([n,l,c])=>(
          <div key={l} style={{background:"var(--surface)",padding:"16px",textAlign:"center"}}>
            <div style={{fontFamily:"var(--font-body)",fontSize:"20px",fontWeight:700,color:c,marginBottom:"4px",letterSpacing:"-0.02em"}}>{n}</div>
            <div style={{fontFamily:"var(--font-body)",fontSize:"12px",color:"var(--muted)"}}>{l}</div>
          </div>
        ))}
      </div>

      {/* AI Narrative */}
      {aiNarrative && (
        <div style={{border:"1px solid #b48cff",background:"var(--surface)",overflow:"hidden"}}>
          <PH title="AI NARRATIVE SUMMARY" />
          <div style={{padding:"20px",fontSize:"13px",color:"var(--muted)",lineHeight:1.8,borderLeft:"2px solid #b48cff",margin:"20px"}}>{aiNarrative}</div>
        </div>
      )}

      {/* High Entropy Packets from Anomaly Route */}
      {highEnt.length>0 && (
        <div style={{border:"1px solid var(--red)",background:"var(--surface)",overflow:"hidden"}}>
          <PH title={`HIGH-ENTROPY PAYLOADS — POSSIBLE ENCRYPTION / C2 BEACONS (${highEnt.length})`} />
          <div style={{padding:"18px",display:"flex",flexDirection:"column",gap:"8px"}}>
            {highEnt.map((h,i)=>(
              <div key={i} style={{display:"flex",gap:"14px",padding:"8px 12px",background:"rgba(255,51,85,0.04)",border:"1px solid rgba(255,51,85,0.15)",fontFamily:"var(--font-mono)",fontSize:"10px",flexWrap:"wrap"}}>
                <span style={{color:"var(--accent)"}}>{h.src} → {h.dst}</span>
                <span style={{color:"var(--red)",marginLeft:"auto"}}>{h.entropy} bits · {h.entropy_label}</span>
                <span style={{color:"var(--muted)"}}>{fmtBytes(h.payload_size)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Anomaly-Scored Flows Table */}
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="ANOMALY-SCORED FLOW TABLE" actions={[{label:"JSON EXPORT",fn:()=>downloadJson(anomalyData,`anomaly_${caseInfo?.case_id?.slice(0,8)}.json`)}]} />
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse",minWidth:"700px"}}>
            <thead><tr style={{background:"var(--surface2)"}}>{["SCORE","LABEL","SRC IP","DST IP","PORT","PROTO","PKTS","REASON"].map(h=>(
              <th key={h} style={{fontFamily:"var(--font-mono)",fontSize:"9px",letterSpacing:"2px",color:"var(--muted)",textAlign:"left",padding:"8px 12px",borderBottom:"1px solid var(--border)"}}>{h}</th>
            ))}</tr></thead>
            <tbody>
              {scored.slice(0,50).map((sf,i)=>{
                const f = sf.flow;
                const lc = labelColor(sf.anomaly_label);
                return (
                  <tr key={i} onMouseEnter={e=>e.currentTarget.style.background="rgba(0,212,255,0.02)"} onMouseLeave={e=>e.currentTarget.style.background="transparent"}>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"11px",padding:"7px 12px",color:lc,borderBottom:"1px solid var(--border)",fontWeight:700}}>{sf.anomaly_score}</td>
                    <td style={{padding:"7px 12px",borderBottom:"1px solid var(--border)"}}>
                      <span style={{fontFamily:"var(--font-mono)",fontSize:"9px",padding:"2px 6px",color:lc,border:`1px solid ${lc}`,background:`${lc}15`}}>{sf.anomaly_label}</span>
                    </td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 12px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{f.src_ip}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 12px",color:"var(--accent)",borderBottom:"1px solid var(--border)"}}>{f.dst_ip}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 12px",borderBottom:"1px solid var(--border)"}}>{f.dst_port}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 12px",borderBottom:"1px solid var(--border)"}}>{f.protocol}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"10px",padding:"7px 12px",borderBottom:"1px solid var(--border)"}}>{f.packet_count}</td>
                    <td style={{fontFamily:"var(--font-mono)",fontSize:"9px",padding:"7px 12px",color:"var(--muted)",borderBottom:"1px solid var(--border)"}}>{sf.reason}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

/* ══ TAB: REPORT ═════════════════════════════════════════════════════ */
const TabReport = () => {
  const { fetchReport, reportData, loading } = useAnalysis();
  const { caseId, caseInfo } = useMode();
  useEffect(() => { fetchReport(); }, []);
  if (loading.report) return <Spinner />;
  if (!reportData) return <NoData />;
  const r = reportData;
  const sevColor = s => s==="HIGH"?"var(--red)":s==="MEDIUM"?"var(--orange)":"var(--yellow)";

  const openPdf = () => {
    if (!caseId) return;
    window.open(getPdfUrl(caseId), "_blank");
  };

  return (
    <div style={{padding:"28px"}}>
      <div style={{border:"1px solid var(--border)",background:"var(--surface)",overflow:"hidden"}}>
        <PH title="FORENSIC REPORT PREVIEW"
          actions={[
            {label:"JSON EXPORT", fn:()=>downloadJson(reportData,`report_${caseId?.slice(0,8)}.json`)},
            {label:"PDF EXPORT",  fn:openPdf, color:"var(--accent)"},
          ]} />
        <div style={{padding:"24px"}}>
          <div style={{background:"var(--bg)",border:"1px solid var(--border)",padding:"28px",fontSize:"14px",lineHeight:1.8}}>
            <div style={{fontFamily:"var(--font-body)",fontSize:"18px",fontWeight:700,letterSpacing:"-0.01em",marginBottom:"6px"}}>Forensic Analysis Report</div>
            <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",color:"var(--muted)",borderBottom:"1px solid var(--border)",paddingBottom:"14px",marginBottom:"18px",lineHeight:2}}>
              Case ID: {r.case_id} · Analyst: {r.analyst} · Date: {r.ingestion_time?.slice(0,10)}<br/>
              File: {r.filename} · Size: {fmtBytes(r.file_size||0)}<br/>
              MD5: {r.hashes?.md5}<br/>
              SHA-256: {r.hashes?.sha256}
            </div>
            <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"3px",color:"var(--accent)",margin:"18px 0 8px",display:"flex",alignItems:"center",gap:"8px"}}>
              <span style={{color:"var(--muted2)"}}>//</span> EXECUTIVE SUMMARY
            </div>
            <p style={{color:"var(--muted)",fontSize:"13px",lineHeight:1.8}}>
              Analysis of <strong style={{color:"var(--text)"}}>{r.filename}</strong> (Case {r.case_id?.slice(0,8)}…) — {r.summary?.total_packets?.toLocaleString()} packets, {r.total_flows} flows, {r.total_alerts} alert{r.total_alerts!==1?"s":""} detected.
              {r.total_alerts>0?" Suspicious activity was identified — see findings below.":" No threats detected."}
            </p>
            {r.alerts?.length>0&&(
              <>
                <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"3px",color:"var(--accent)",margin:"18px 0 8px",display:"flex",alignItems:"center",gap:"8px"}}>
                  <span style={{color:"var(--muted2)"}}>//</span> FINDINGS
                </div>
                {r.alerts.map((a,i)=>(
                  <div key={i} style={{padding:"8px 14px",borderLeft:`2px solid ${sevColor(a.severity)}`,background:`${sevColor(a.severity)}08`,marginBottom:"8px",fontSize:"13px"}}>
                    <strong style={{color:sevColor(a.severity)}}>[{a.severity}]</strong> {a.rule}
                    {a.mitre_technique_id&&<span style={{fontFamily:"var(--font-mono)",fontSize:"9px",color:"var(--muted2)",marginLeft:"8px"}}>↗ {a.mitre_technique_id} · {a.mitre_tactic}</span>}
                    <br/><span style={{color:"var(--muted)"}}>{a.explanation}</span>
                  </div>
                ))}
              </>
            )}
            <div style={{fontFamily:"var(--font-mono)",fontSize:"10px",letterSpacing:"3px",color:"var(--accent)",margin:"18px 0 8px",display:"flex",alignItems:"center",gap:"8px"}}>
              <span style={{color:"var(--muted2)"}}>//</span> TIMELINE SUMMARY
            </div>
            <p style={{color:"var(--muted)",fontSize:"13px",lineHeight:1.8}}>
              {r.timeline?.map(e=>e.event).join(" → ")||"No timeline events recorded."}
            </p>

            <div style={{marginTop:"24px",paddingTop:"14px",borderTop:"1px solid var(--border)",fontFamily:"var(--font-mono)",fontSize:"9px",color:"var(--muted2)"}}>
              Generated by PCAP Manager v3.0 · MSc Cybersecurity Forensics Platform · {new Date().toISOString().slice(0,19)} UTC
            </div>
          </div>

          <button onClick={openPdf} style={{
            marginTop:"16px",width:"100%",padding:"14px",
            fontFamily:"var(--font-body)",fontSize:"14px",fontWeight:500,
            border:"1px solid var(--accent)",background:"var(--accent-dim)",color:"var(--accent)",
            cursor:"pointer",transition:"all var(--transition)",borderRadius:"var(--radius)"
          }}
          onMouseEnter={e=>e.currentTarget.style.background="rgba(76,155,248,0.2)"}
          onMouseLeave={e=>e.currentTarget.style.background="var(--accent-dim)"}>
            Download Forensic PDF Report
          </button>
        </div>
      </div>
    </div>
  );
};



/* ══ SIDEBAR CONFIG ══════════════════════════════════════════════════ */
function buildSidebarSections(alertCount) {
  return [
    { section:"Evidence",  items:[
      { id:"upload",   icon:null, label:"File Intake",         badge:null },
      { id:"hashes",   icon:null, label:"Hash Verification",   badge:null },
      { id:"custody",  icon:null, label:"Chain of Custody",    badge:null },
    ]},
    { section:"Analysis",  items:[
      { id:"stats",    icon:null, label:"Traffic Statistics",   badge:null },
      { id:"flows",    icon:null, label:"Flow Reconstruction",  badge:null },
      { id:"payload",  icon:null, label:"Payload Inspector",    badge:null },
    ]},
    { section:"Network",   items:[
      { id:"dns",           icon:null, label:"DNS Analysis",         badge:null },
      { id:"http",          icon:null, label:"HTTP Reconstruction",  badge:null },
      { id:"geoip",         icon:null, label:"GeoIP Map",            badge:null },
      { id:"network_graph", icon:null, label:"Network Graph",        badge:null },
    ]},
    { section:"Detection", items:[
      { id:"alerts",   icon:null, label:"Attack Alerts",        badge: alertCount > 0 ? String(alertCount) : null },
      { id:"timeline", icon:null, label:"Timeline",             badge:null },
    ]},
    { section:"Intelligence", items:[
      { id:"ai",       icon:null, label:"ML / Anomaly Engine",  badge:null },
    ]},
    { section:"Output",    items:[
      { id:"report",   icon:null, label:"Forensic Report",      badge:null },
    ]},
  ];
}

/* ══ MAIN COMPONENT ══════════════════════════════════════════════════ */
export default function ForensicDashboard() {
  const [activeTab, setActiveTab] = useState("upload");
  const { caseInfo, caseId, reset, alertsData } = useMode();
  const alertCount = alertsData?.alerts?.length || 0;

  const handleNewFile = () => { reset(); setActiveTab("upload"); };

  const TABS = {
    upload:        <TabUpload   onUpload={() => setActiveTab("hashes")} />,
    hashes:        <TabHashes   />,
    custody:       <TabCustody  />,
    stats:         <TabStats    onViewAlerts={() => setActiveTab("alerts")} onViewAi={() => setActiveTab("ai")} />,
    flows:         <TabFlows    />,
    payload:       <TabPayload  />,
    dns:           <TabDns      />,
    http:          <TabHttp     />,
    geoip:         <TabGeoip    />,
    network_graph: <TabNetworkGraph />,
    alerts:        <TabAlerts   />,
    timeline:      <TabTimeline />,
    ai:            <TabAi       />,
    report:        <TabReport   />,
  };

  return (
    <div style={{ minHeight:"100vh", paddingTop:"58px" }}>
      <div style={{ display:"grid", gridTemplateColumns:"240px 1fr", gridTemplateRows:"auto 1fr", minHeight:"calc(100vh - 58px)" }}>

        {/* ── Page header ── */}
        <div style={{ gridColumn:"1/-1", display:"flex", alignItems:"center", justifyContent:"space-between", padding:"14px 28px", borderBottom:"1px solid var(--border)", background:"var(--surface)" }}>
          <div style={{ display:"flex", alignItems:"center", gap:"14px" }}>
            <span style={{ fontFamily:"var(--font-mono)", fontSize:"11px", padding:"3px 10px", color:"var(--accent)", border:"1px solid var(--accent)", background:"var(--accent-dim)", borderRadius:"var(--radius)" }}>Forensic</span>
            <div>
              <div style={{ fontFamily:"var(--font-body)", fontSize:"15px", fontWeight:600, color:"var(--text)", letterSpacing:"-0.01em" }}>Analysis Workspace</div>
              <div style={{ fontFamily:"var(--font-mono)", fontSize:"12px", color:"var(--muted)" }}>
                {caseInfo ? `${caseInfo.case_id?.slice(0,8)}… · ${caseInfo.filename} · ${fmtBytes(caseInfo.file_size||0)}` : "No file loaded — drop a PCAP to begin"}
              </div>
            </div>
          </div>
          <div style={{ display:"flex", alignItems:"center", gap:"10px" }}>
            {caseInfo && (
              <div style={{ fontFamily:"var(--font-body)", fontSize:"13px", color:"var(--green)", display:"flex", alignItems:"center", gap:"6px" }}>
                <span className="blink" style={{ width:"6px", height:"6px", background:"var(--green)", borderRadius:"50%", display:"inline-block" }} />
                Verified
              </div>
            )}
            <button onClick={handleNewFile} style={{ fontFamily:"var(--font-body)", fontSize:"13px", padding:"7px 14px", border:"1px solid var(--border2)", background:"transparent", color:"var(--text-dim)", cursor:"pointer", borderRadius:"var(--radius)" }}>New file</button>
            <button onClick={() => setActiveTab("report")} style={{ fontFamily:"var(--font-body)", fontSize:"13px", padding:"7px 14px", border:"1px solid var(--accent)", background:"var(--accent-dim)", color:"var(--accent)", cursor:"pointer", borderRadius:"var(--radius)" }}>Export report</button>
          </div>
        </div>

        {/* ── Sidebar ── */}
        <aside style={{ borderRight:"1px solid var(--border)", background:"var(--surface)", padding:"16px 0", overflowY:"auto" }}>
          {buildSidebarSections(alertCount).map(({ section, items }) => (
            <div key={section}>
              <div style={{ fontFamily:"var(--font-body)", fontSize:"11px", fontWeight:600, color:"var(--muted2)", textTransform:"uppercase", letterSpacing:"0.06em", padding:"10px 20px 4px" }}>{section}</div>
              {items.map(({ id, label, badge }) => (
                <div key={id} onClick={() => setActiveTab(id)} style={{
                  display:"flex", alignItems:"center", gap:"10px", padding:"9px 20px",
                  fontFamily:"var(--font-body)", fontSize:"14px",
                  color:     activeTab===id ? "var(--accent)" : "var(--text-dim)",
                  background:activeTab===id ? "var(--accent-dim)" : "transparent",
                  borderLeft:activeTab===id ? "2px solid var(--accent)" : "2px solid transparent",
                  cursor:"pointer", transition:"all var(--transition)"
                }}
                onMouseEnter={e=>{ if(activeTab!==id){ e.currentTarget.style.color="var(--text)"; e.currentTarget.style.background="rgba(255,255,255,0.03)"; }}}
                onMouseLeave={e=>{ if(activeTab!==id){ e.currentTarget.style.color="var(--text-dim)"; e.currentTarget.style.background="transparent"; }}}
                >
                  <span>{label}</span>
                  {badge && <span style={{ marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:"11px", padding:"1px 7px", background:"var(--red)", color:"white", borderRadius:"10px" }}>{badge}</span>}
                </div>
              ))}
              <div style={{ height:"1px", background:"var(--border)", margin:"8px 0" }} />
            </div>
          ))}
        </aside>

        {/* ── Main content ── */}
        <main style={{ overflowY:"auto", background:"var(--bg)" }}>
          {TABS[activeTab]}
        </main>
      </div>
    </div>
  );
}
