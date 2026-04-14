import { useNavigate } from "react-router-dom";

/* SVG icons replacing emojis */
const IconAnalysis = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <rect x="2" y="10" width="3" height="8" rx="1" fill="currentColor" opacity="0.6"/>
    <rect x="7" y="6"  width="3" height="12" rx="1" fill="currentColor" opacity="0.8"/>
    <rect x="12" y="2" width="3" height="16" rx="1" fill="currentColor"/>
    <rect x="17" y="8" width="3" height="10" rx="1" fill="currentColor" opacity="0.7"/>
  </svg>
);
const IconNetflow = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <circle cx="4" cy="10" r="2.5" stroke="currentColor" strokeWidth="1.5"/>
    <circle cx="16" cy="5"  r="2.5" stroke="currentColor" strokeWidth="1.5"/>
    <circle cx="16" cy="15" r="2.5" stroke="currentColor" strokeWidth="1.5"/>
    <path d="M6.5 9.5L13.5 6" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"/>
    <path d="M6.5 10.5L13.5 14" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"/>
  </svg>
);
const IconDetect = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <path d="M10 2L3 5v6c0 3.9 3 7.5 7 8.5C17 18.5 20 14.9 20 11V5l-7-3z" stroke="currentColor" strokeWidth="1.5" fill="none" strokeLinejoin="round"/>
    <path d="M7 10l2 2 4-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>
);
const IconDns = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <circle cx="10" cy="10" r="7.5" stroke="currentColor" strokeWidth="1.5"/>
    <path d="M10 2.5c-3 3-3 12 0 15M10 2.5c3 3 3 12 0 15M2.5 10h15" stroke="currentColor" strokeWidth="1.2"/>
  </svg>
);
const IconHttp = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <rect x="2" y="4" width="16" height="13" rx="2" stroke="currentColor" strokeWidth="1.5"/>
    <path d="M2 8h16" stroke="currentColor" strokeWidth="1.2"/>
    <circle cx="5.5" cy="6" r="1" fill="currentColor" opacity="0.5"/>
    <circle cx="8.5" cy="6" r="1" fill="currentColor" opacity="0.5"/>
  </svg>
);
const IconGeo = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <circle cx="10" cy="10" r="7.5" stroke="currentColor" strokeWidth="1.5"/>
    <path d="M10 2.5v15M2.5 10h15" stroke="currentColor" strokeWidth="1.2"/>
    <path d="M4.5 5.5c2 1 5 0 7 2s0 5 3 6" stroke="currentColor" strokeWidth="1" opacity="0.7"/>
  </svg>
);
const IconMl = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <circle cx="10" cy="10" r="3" stroke="currentColor" strokeWidth="1.5"/>
    <circle cx="10" cy="3.5" r="1.5" stroke="currentColor" strokeWidth="1.2"/>
    <circle cx="10" cy="16.5" r="1.5" stroke="currentColor" strokeWidth="1.2"/>
    <circle cx="3.5" cy="10" r="1.5" stroke="currentColor" strokeWidth="1.2"/>
    <circle cx="16.5" cy="10" r="1.5" stroke="currentColor" strokeWidth="1.2"/>
    <path d="M10 7v-2M10 15v-2M7 10H5.5M15 10h-2" stroke="currentColor" strokeWidth="1.2"/>
  </svg>
);
const IconReport = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <rect x="4" y="2" width="12" height="16" rx="2" stroke="currentColor" strokeWidth="1.5"/>
    <path d="M7 7h6M7 10h6M7 13h4" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"/>
  </svg>
);
const IconIntegrity = () => (
  <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
    <path d="M10 1.5L3 4.5v6c0 4.2 3.2 8 7 9 3.8-1 7-4.8 7-9v-6L10 1.5z" stroke="currentColor" strokeWidth="1.4" fill="none"/>
    <path d="M7 10l2 2 4-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>
);
const IconArrow = () => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
    <path d="M3 8h10M9 4l4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>
);
const IconFolder = () => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
    <path d="M2 4.5A1.5 1.5 0 013.5 3h3L8 5h4.5A1.5 1.5 0 0114 6.5v5A1.5 1.5 0 0112.5 13h-9A1.5 1.5 0 012 11.5v-7z" stroke="currentColor" strokeWidth="1.3"/>
  </svg>
);

const FeatureCard = ({ num, label, icon, title, desc, accentColor }) => (
  <div style={{ background:"var(--bg)", padding:"28px 24px" }}>
    <div style={{
      display:"flex", alignItems:"center", gap:"10px", marginBottom:"14px"
    }}>
      <span style={{ color: accentColor || "var(--accent)" }}>{icon}</span>
      <div style={{
        fontFamily:"var(--font-mono)", fontSize:"12px",
        color: accentColor || "var(--accent)", letterSpacing:"0.04em"
      }}>
        {String(num).padStart(2,"0")}
      </div>
    </div>
    <div style={{
      fontFamily:"var(--font-body)", fontSize:"14px",
      fontWeight:600, marginBottom:"6px",
      color:"var(--text)", letterSpacing:"-0.01em"
    }}>{title}</div>
    <div style={{
      fontFamily:"var(--font-mono)", fontSize:"11px",
      color:"var(--muted)", marginBottom:"10px", letterSpacing:"0.03em"
    }}>{label}</div>
    <p style={{ fontSize:"13px", color:"var(--text-dim)", lineHeight:1.65 }}>{desc}</p>
  </div>
);

export default function Home() {
  const navigate = useNavigate();

  return (
    <div style={{ position:"relative", zIndex:10 }}>

      {/* ── HERO ── */}
      <section style={{
        minHeight:"100vh", display:"flex", flexDirection:"column",
        alignItems:"center", justifyContent:"center",
        padding:"100px 40px 60px", textAlign:"center", position:"relative"
      }}>
        {/* Status badge */}
        <div className="anim-fade-up" style={{
          display:"inline-flex", alignItems:"center", gap:"8px",
          fontFamily:"var(--font-mono)", fontSize:"12px",
          color:"var(--green)", marginBottom:"32px",
          padding:"6px 14px",
          border:"1px solid rgba(62,184,122,0.3)",
          background:"rgba(62,184,122,0.06)",
          borderRadius:"20px"
        }}>
          <span className="blink" style={{
            width:"6px", height:"6px", borderRadius:"50%",
            background:"var(--green)", display:"inline-block", flexShrink:0
          }} />
          System operational
        </div>

        {/* Title */}
        <h1 className="anim-fade-up-2" style={{
          fontFamily:"var(--font-body)",
          fontSize:"clamp(40px, 6vw, 80px)", fontWeight:700,
          lineHeight:1.1, letterSpacing:"-0.03em", marginBottom:"20px",
          color:"var(--text)"
        }}>
          Network Forensics
          <span style={{ display:"block", color:"var(--accent)" }}>
            & Attack Detection
          </span>
        </h1>

        <p className="anim-fade-up-3" style={{
          fontSize:"17px", color:"var(--text-dim)", maxWidth:"540px",
          lineHeight:1.7, margin:"0 auto 48px", fontWeight:400
        }}>
          A modular PCAP analysis platform for{" "}
          <strong style={{ color:"var(--text)", fontWeight:500 }}>network forensics</strong>,{" "}
          <strong style={{ color:"var(--text)", fontWeight:500 }}>session reconstruction</strong>, and{" "}
          <strong style={{ color:"var(--text)", fontWeight:500 }}>rule-based attack detection</strong>.
          Designed for reproducibility, explainability, and forensic integrity.
        </p>

        {/* CTA Cards */}
        <div className="anim-fade-up-4" style={{
          display:"flex", flexDirection:"column", alignItems:"center",
          gap:"12px", maxWidth:"480px", width:"100%", margin:"0 auto 48px"
        }}>
          <div onClick={() => navigate("/forensic")} style={{
            width:"100%", padding:"28px 28px",
            border:"1px solid var(--border)", background:"var(--surface)",
            cursor:"pointer", transition:"all var(--transition)", textAlign:"left",
            position:"relative", overflow:"hidden",
            borderRadius:"var(--radius)"
          }}
          onMouseEnter={e => {
            e.currentTarget.style.borderColor = "var(--accent)";
            e.currentTarget.style.background  = "var(--surface2)";
          }}
          onMouseLeave={e => {
            e.currentTarget.style.borderColor = "var(--border)";
            e.currentTarget.style.background  = "var(--surface)";
          }}>
            <div style={{
              fontFamily:"var(--font-mono)", fontSize:"12px",
              color:"var(--accent)", display:"block", marginBottom:"8px"
            }}>Forensic Analysis</div>
            <div style={{
              fontFamily:"var(--font-body)", fontSize:"17px",
              fontWeight:600, letterSpacing:"-0.01em", marginBottom:"10px",
              display:"flex", alignItems:"center", gap:"8px"
            }}>
              Open Forensic Dashboard
              <span style={{ color:"var(--accent)" }}><IconArrow /></span>
            </div>
            <p style={{ fontSize:"14px", color:"var(--text-dim)", lineHeight:1.6, margin:0 }}>
              Full chain of custody, cryptographic hashing, attack detection,
              DNS &amp; HTTP analysis, GeoIP enrichment, ML findings, and PDF report generation.
            </p>
          </div>

          <button onClick={() => navigate("/cases")} style={{
            width:"100%", padding:"13px",
            fontFamily:"var(--font-body)", fontSize:"14px",
            color:"var(--text-dim)", background:"transparent",
            border:"1px solid var(--border2)", cursor:"pointer",
            transition:"all var(--transition)", borderRadius:"var(--radius)",
            display:"flex", alignItems:"center", justifyContent:"center", gap:"8px"
          }}
          onMouseEnter={e => { e.currentTarget.style.color="var(--text)"; e.currentTarget.style.borderColor="var(--border)"; }}
          onMouseLeave={e => { e.currentTarget.style.color="var(--text-dim)"; e.currentTarget.style.borderColor="var(--border2)"; }}
          >
            <IconFolder /> View all cases
          </button>
        </div>
      </section>

      {/* ── CAPABILITIES ── */}
      <section style={{
        position:"relative", zIndex:10, padding:"64px 80px",
        borderTop:"1px solid var(--border)", background:"var(--surface)"
      }}>
        {/* Stats bar */}
        <div style={{
          display:"flex", justifyContent:"center", gap:"64px",
          marginBottom:"48px", paddingBottom:"32px",
          borderBottom:"1px solid var(--border)"
        }}>
          {[
            { val:"13",  label:"Analysis tabs"    },
            { val:"6",   label:"Attack detectors" },
            { val:"ML",  label:"Local AI engine"  },
            { val:"PDF", label:"Export ready"     },
          ].map(({ val, label }) => (
            <div key={label} style={{ textAlign:"center" }}>
              <div style={{
                fontFamily:"var(--font-body)", fontSize:"28px", fontWeight:700,
                color:"var(--accent)", letterSpacing:"-0.02em"
              }}>{val}</div>
              <div style={{
                fontFamily:"var(--font-body)", fontSize:"13px",
                color:"var(--muted)", marginTop:"4px"
              }}>{label}</div>
            </div>
          ))}
        </div>

        <div style={{ textAlign:"center", marginBottom:"48px" }}>
          <div style={{
            fontFamily:"var(--font-mono)", fontSize:"12px",
            color:"var(--accent)", marginBottom:"10px"
          }}>Platform Capabilities</div>
          <h2 style={{
            fontFamily:"var(--font-body)", fontSize:"26px",
            fontWeight:700, letterSpacing:"-0.02em"
          }}>What it does</h2>
        </div>

        {/* Feature grid */}
        <div style={{
          display:"grid", gridTemplateColumns:"repeat(3,1fr)",
          gap:"1px", background:"var(--border)",
          maxWidth:"1100px", margin:"0 auto"
        }}>
          <FeatureCard num={1} label="PCAP INGESTION"  icon={<IconReport />}    title="Evidence Intake"
            desc="Chain-of-custody grade ingestion: MD5/SHA-256 hashing, magic byte validation, case ID assignment, and analyst notes." />
          <FeatureCard num={2} label="TRAFFIC STATS"   icon={<IconAnalysis />}  title="Traffic Overview"
            desc="Protocol distribution, packet counts, top source IPs, byte-level breakdown and session statistics." />
          <FeatureCard num={3} label="FLOW SESSIONS"   icon={<IconNetflow />}   title="Session Reconstruction"
            desc="TCP/UDP 5-tuple session reconstruction with duration, byte counts, PPS rate, and JSON export." />
          <FeatureCard num={4} label="ATTACK DETECTION" icon={<IconDetect />}   title="6-Rule Attack Detection"
            accentColor="var(--orange)"
            desc="Port scan, brute force, ICMP flood, SYN flood, DNS exfiltration, and high-frequency anomaly — all MITRE ATT&CK v14 mapped." />
          <FeatureCard num={5} label="DNS ANALYSIS"    icon={<IconDns />}       title="DNS Inspection"
            desc="Full DNS query log, suspicious domain flagging, DGA heuristics, and query-type breakdown with entropy scoring." />
          <FeatureCard num={6} label="HTTP RECON"      icon={<IconHttp />}      title="HTTP Reconstruction"
            desc="Parse HTTP/1.x requests and responses from raw TCP data — method, host, URI, status code, content-length." />
          <FeatureCard num={7} label="GEOIP"           icon={<IconGeo />}       title="IP Geolocation Map"
            desc="SVG world dot-plot of public IP origins plus enrichment table with country, city, ASN and coordinates." />
          <FeatureCard num={8} label="ML ANOMALY"      icon={<IconMl />}        title="Isolation Forest ML"
            accentColor="var(--purple)"
            desc="Unsupervised Isolation Forest (scikit-learn) trained per-capture, no labels required. Per-flow anomaly scores with Shannon entropy analysis." />
          <FeatureCard num={9} label="REPORTING"       icon={<IconReport />}    title="Forensic PDF Report"
            desc="Auto-generated PDF report with case metadata, MITRE ATT&CK findings, timeline, hashes, and AI executive summary." />
        </div>

        {/* Info banners */}
        <div style={{
          maxWidth:"1100px", margin:"20px auto 0",
          display:"grid", gridTemplateColumns:"1fr 1fr", gap:"12px"
        }}>
          <div style={{
            padding:"20px 24px",
            border:"1px solid var(--border2)",
            background:"rgba(155,127,212,0.04)",
            display:"flex", alignItems:"center", gap:"16px",
            borderRadius:"var(--radius)"
          }}>
            <span style={{ color:"var(--purple)", flexShrink:0 }}><IconMl /></span>
            <div style={{ flex:1 }}>
              <div style={{
                fontFamily:"var(--font-mono)", fontSize:"12px",
                color:"var(--purple)", marginBottom:"4px"
              }}>Local ML — Isolation Forest</div>
              <p style={{ fontSize:"13px", color:"var(--text-dim)", lineHeight:1.6, margin:0 }}>
                Unsupervised anomaly detection via scikit-learn. No API key. Trains fresh on each capture with 10% contamination threshold.
              </p>
            </div>
            <div style={{
              fontFamily:"var(--font-mono)", fontSize:"12px",
              padding:"4px 12px", border:"1px solid var(--purple)",
              color:"var(--purple)", whiteSpace:"nowrap",
              borderRadius:"var(--radius)", flexShrink:0
            }}>local</div>
          </div>

          <div style={{
            padding:"20px 24px",
            border:"1px solid var(--border2)",
            background:"rgba(232,130,58,0.04)",
            display:"flex", alignItems:"center", gap:"16px",
            borderRadius:"var(--radius)"
          }}>
            <span style={{ color:"var(--orange)", flexShrink:0 }}><IconDetect /></span>
            <div style={{ flex:1 }}>
              <div style={{
                fontFamily:"var(--font-mono)", fontSize:"12px",
                color:"var(--orange)", marginBottom:"4px"
              }}>MITRE ATT&CK v14 — Mapped</div>
              <p style={{ fontSize:"13px", color:"var(--text-dim)", lineHeight:1.6, margin:0 }}>
                Every detection alert mapped to a MITRE ATT&CK technique ID, tactic, and description. Fully offline.
              </p>
            </div>
            <div style={{
              fontFamily:"var(--font-mono)", fontSize:"12px",
              padding:"4px 12px", border:"1px solid var(--orange)",
              color:"var(--orange)", whiteSpace:"nowrap",
              borderRadius:"var(--radius)", flexShrink:0
            }}>active</div>
          </div>
        </div>
      </section>
    </div>
  );
}
