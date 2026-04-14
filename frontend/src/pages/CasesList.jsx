import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { getCases, deleteCase } from "../services/api";
import { useMode } from "../context/ModeContext";

const fmtBytes = b => b > 1048576 ? `${(b/1048576).toFixed(2)} MB` : `${(b/1024).toFixed(1)} KB`;
const fmtDate  = s => s ? s.slice(0,19).replace("T"," ")+" UTC" : "—";

const IconTrash = () => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <path d="M5.5 6.5v5M9.5 6.5v5M2 4h11M6 4V2.5A.5.5 0 016.5 2h2a.5.5 0 01.5.5V4m-6 0h7l-.8 8.5H4.3L3.5 4z"
      stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>
);
const IconSearch = () => (
  <svg width="15" height="15" viewBox="0 0 15 15" fill="none">
    <circle cx="6.5" cy="6.5" r="4" stroke="currentColor" strokeWidth="1.3"/>
    <path d="M9.5 9.5L13 13" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"/>
  </svg>
);
const IconPlus = () => (
  <svg width="14" height="14" viewBox="0 0 14 14" fill="none">
    <path d="M7 2v10M2 7h10" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/>
  </svg>
);
const IconFile = () => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
    <path d="M4 2h6l4 4v8a1 1 0 01-1 1H4a1 1 0 01-1-1V3a1 1 0 011-1z" stroke="currentColor" strokeWidth="1.2"/>
    <path d="M10 2v4h4" stroke="currentColor" strokeWidth="1.2" strokeLinejoin="round"/>
    <path d="M5 9h6M5 11.5h4" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round"/>
  </svg>
);

export default function CasesList() {
  const navigate = useNavigate();
  const { setCaseId, setCaseInfo, reset } = useMode();

  const [cases,    setCases]   = useState([]);
  const [loading,  setLoading] = useState(true);
  const [query,    setQuery]   = useState("");
  const [deleting, setDeleting] = useState(null);

  useEffect(() => {
    getCases()
      .then(r => setCases(r.data.sort((a,b) => b.ingestion_time?.localeCompare(a.ingestion_time))))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const filtered = cases.filter(c =>
    c.filename?.toLowerCase().includes(query.toLowerCase()) ||
    c.case_id?.toLowerCase().includes(query.toLowerCase())
  );

  const openCase = (c) => {
    reset();
    setCaseId(c.case_id);
    setCaseInfo(c);
    navigate("/forensic");
  };

  const handleDelete = async (e, id) => {
    e.stopPropagation();
    if (!window.confirm("Delete this case and its PCAP file? This cannot be undone.")) return;
    setDeleting(id);
    try {
      await deleteCase(id);
      setCases(prev => prev.filter(c => c.case_id !== id));
    } catch {}
    setDeleting(null);
  };

  return (
    <div style={{ paddingTop:"58px", minHeight:"100vh", background:"var(--bg)" }}>

      {/* Header */}
      <div style={{
        borderBottom:"1px solid var(--border)", background:"var(--surface)",
        padding:"20px 40px", display:"flex", alignItems:"center", justifyContent:"space-between"
      }}>
        <div>
          <div style={{
            fontFamily:"var(--font-mono)", fontSize:"12px",
            color:"var(--accent)", marginBottom:"4px"
          }}>Case Management</div>
          <div style={{
            fontFamily:"var(--font-body)", fontSize:"20px",
            fontWeight:700, letterSpacing:"-0.02em"
          }}>All Forensic Cases</div>
        </div>

        <button
          onClick={() => navigate("/forensic")}
          style={{
            fontFamily:"var(--font-body)", fontSize:"14px", fontWeight:500,
            padding:"10px 20px", border:"1px solid var(--accent)",
            background:"var(--accent-dim)", color:"var(--accent)",
            cursor:"pointer", transition:"all var(--transition)",
            borderRadius:"var(--radius)",
            display:"flex", alignItems:"center", gap:"8px"
          }}
          onMouseEnter={e => e.currentTarget.style.background="rgba(76,155,248,0.18)"}
          onMouseLeave={e => e.currentTarget.style.background="var(--accent-dim)"}
        >
          <IconPlus /> Upload new PCAP
        </button>
      </div>

      <div style={{ padding:"32px 40px" }}>

        {/* Search + stats row */}
        <div style={{ display:"flex", alignItems:"center", gap:"24px", marginBottom:"24px" }}>
          {/* Search */}
          <div style={{ position:"relative", width:"360px" }}>
            <span style={{
              position:"absolute", left:"12px", top:"50%", transform:"translateY(-50%)",
              color:"var(--muted)", pointerEvents:"none", display:"flex"
            }}>
              <IconSearch />
            </span>
            <input
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Search by filename or case ID"
              style={{
                width:"100%", padding:"10px 14px 10px 36px",
                background:"var(--surface)", border:"1px solid var(--border2)",
                color:"var(--text)", fontFamily:"var(--font-body)", fontSize:"14px",
                outline:"none", borderRadius:"var(--radius)"
              }}
              onFocus={e => e.target.style.borderColor="var(--accent)"}
              onBlur={e  => e.target.style.borderColor="var(--border2)"}
            />
          </div>

          {/* Stats */}
          <div style={{ display:"flex", gap:"28px" }}>
            {[
              [cases.length,                                         "Total"],
              [cases.filter(c=>c.summary?.total_packets>0).length,  "With packets"],
              [filtered.length,                                      "Showing"],
            ].map(([n,l]) => (
              <div key={l} style={{ display:"flex", alignItems:"baseline", gap:"6px" }}>
                <span style={{ fontFamily:"var(--font-body)", fontSize:"20px", fontWeight:700, color:"var(--accent)" }}>{n}</span>
                <span style={{ fontFamily:"var(--font-body)", fontSize:"13px", color:"var(--muted)" }}>{l}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Table */}
        {loading ? (
          <div style={{
            textAlign:"center", padding:"80px",
            fontFamily:"var(--font-body)", fontSize:"15px", color:"var(--muted)"
          }}>
            <div style={{
              width:"28px", height:"28px", border:"2px solid var(--border2)",
              borderTopColor:"var(--accent)", borderRadius:"50%",
              animation:"spin 0.8s linear infinite",
              margin:"0 auto 14px"
            }}/>
            Loading cases...
          </div>
        ) : filtered.length === 0 ? (
          <div style={{
            textAlign:"center", padding:"80px",
            fontFamily:"var(--font-body)", fontSize:"15px", color:"var(--muted)",
            border:"1px dashed var(--border2)", borderRadius:"var(--radius)"
          }}>
            {query ? "No cases match your search." : "No cases yet — upload your first PCAP file."}
          </div>
        ) : (
          <div style={{ border:"1px solid var(--border)", background:"var(--surface)", borderRadius:"var(--radius)", overflow:"hidden" }}>
            {/* Table Header */}
            <div style={{
              display:"grid", gridTemplateColumns:"1.5fr 3fr 1.8fr 1fr 1fr 60px",
              background:"var(--surface2)", borderBottom:"1px solid var(--border)"
            }}>
              {["Case ID","Filename","Uploaded","Packets","Size",""].map((h,i) => (
                <div key={i} style={{
                  fontFamily:"var(--font-body)", fontSize:"12px", fontWeight:600,
                  color:"var(--muted)", padding:"11px 16px", textTransform:"uppercase",
                  letterSpacing:"0.04em"
                }}>{h}</div>
              ))}
            </div>

            {/* Rows */}
            {filtered.map((c, idx) => (
              <div
                key={c.case_id}
                onClick={() => openCase(c)}
                style={{
                  display:"grid", gridTemplateColumns:"1.5fr 3fr 1.8fr 1fr 1fr 60px",
                  borderBottom: idx < filtered.length-1 ? "1px solid var(--border)" : "none",
                  cursor:"pointer", transition:"background var(--transition)"
                }}
                onMouseEnter={e => e.currentTarget.style.background = "rgba(76,155,248,0.04)"}
                onMouseLeave={e => e.currentTarget.style.background = "transparent"}
              >
                {/* Case ID */}
                <div style={{
                  padding:"14px 16px", fontFamily:"var(--font-mono)", fontSize:"13px",
                  color:"var(--accent)", display:"flex", alignItems:"center"
                }}>
                  {c.case_id.slice(0,8).toUpperCase()}…
                </div>

                {/* Filename */}
                <div style={{
                  padding:"14px 16px", display:"flex",
                  alignItems:"center", gap:"10px"
                }}>
                  <span style={{ color:"var(--text-dim)", flexShrink:0 }}><IconFile /></span>
                  <div>
                    <div style={{
                      fontFamily:"var(--font-body)", fontSize:"14px",
                      color:"var(--text)", fontWeight:500
                    }}>{c.filename}</div>
                    <div style={{
                      fontFamily:"var(--font-mono)", fontSize:"12px",
                      color:"var(--muted)", marginTop:"1px"
                    }}>analyst: {c.analyst || "analyst"}</div>
                  </div>
                </div>

                {/* Date */}
                <div style={{
                  padding:"14px 16px", fontFamily:"var(--font-mono)", fontSize:"12px",
                  color:"var(--text-dim)", display:"flex", alignItems:"center"
                }}>
                  {fmtDate(c.ingestion_time)}
                </div>

                {/* Packets */}
                <div style={{
                  padding:"14px 16px", fontFamily:"var(--font-mono)", fontSize:"13px",
                  color:"var(--text)", display:"flex", alignItems:"center"
                }}>
                  {c.summary?.total_packets?.toLocaleString() || "—"}
                </div>

                {/* Size */}
                <div style={{
                  padding:"14px 16px", fontFamily:"var(--font-mono)", fontSize:"13px",
                  color:"var(--text-dim)", display:"flex", alignItems:"center"
                }}>
                  {fmtBytes(c.file_size || 0)}
                </div>

                {/* Delete */}
                <div style={{ padding:"14px 16px", display:"flex", alignItems:"center", justifyContent:"center" }}>
                  <button
                    disabled={deleting === c.case_id}
                    onClick={e => handleDelete(e, c.case_id)}
                    style={{
                      background:"transparent", border:"none",
                      color:"var(--muted)", cursor:"pointer", padding:"6px",
                      transition:"color var(--transition)", display:"flex",
                      opacity: deleting === c.case_id ? 0.4 : 1,
                      borderRadius:"var(--radius)"
                    }}
                    title="Delete case"
                    onMouseEnter={e => e.currentTarget.style.color="var(--red)"}
                    onMouseLeave={e => e.currentTarget.style.color="var(--muted)"}
                  >
                    {deleting === c.case_id ? "…" : <IconTrash />}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Footer note */}
        <div style={{
          marginTop:"16px", fontFamily:"var(--font-body)", fontSize:"13px",
          color:"var(--muted)", textAlign:"center"
        }}>
          Click any row to open the case in the Forensic Dashboard &middot; {cases.length} case{cases.length !== 1 ? "s" : ""} stored
        </div>
      </div>
    </div>
  );
}
