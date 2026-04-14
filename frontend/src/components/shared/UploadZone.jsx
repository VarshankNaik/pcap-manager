import { useCallback, useState } from "react";
import { useDropzone }           from "react-dropzone";
import { useMode }               from "../../context/ModeContext";
import { uploadPcap }            from "../../services/api";

const IconUpload = () => (
  <svg width="36" height="36" viewBox="0 0 36 36" fill="none">
    <path d="M18 24V12M12 18l6-6 6 6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
    <path d="M9 28h18" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
  </svg>
);

export default function UploadZone({ onSuccess, accentColor = "var(--accent)" }) {
  const { setCaseId, setCaseInfo, reset } = useMode();
  const [status,   setStatus]   = useState("idle");
  const [progress, setProgress] = useState(0);
  const [error,    setError]    = useState("");

  const onDrop = useCallback(async (accepted) => {
    if (!accepted.length) return;
    reset();
    setStatus("loading"); setError(""); setProgress(0);

    const iv = setInterval(() => setProgress(p => Math.min(p + 6, 88)), 180);
    try {
      const res = await uploadPcap(accepted[0]);
      clearInterval(iv); setProgress(100);
      setCaseId(res.data.case_id);
      setCaseInfo(res.data);
      setStatus("done");
      onSuccess?.(res.data);
    } catch (e) {
      clearInterval(iv);
      setError(e.response?.data?.detail || "Upload failed — check file format.");
      setStatus("error");
    }
  }, [onSuccess, setCaseId, setCaseInfo, reset]);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: { "application/octet-stream": [".pcap", ".pcapng"] },
    multiple: false,
    disabled: status === "loading",
  });

  const borderColor = isDragActive ? accentColor
    : status === "error"           ? "var(--red)"
    : `${accentColor}40`;

  return (
    <div>
      <div {...getRootProps()} style={{
        border:`1px dashed ${borderColor}`,
        background: isDragActive ? `${accentColor}10` : "rgba(76,155,248,0.02)",
        padding:"52px 40px",
        display:"flex", flexDirection:"column", alignItems:"center", gap:"14px",
        cursor: status === "loading" ? "not-allowed" : "pointer",
        transition:"all var(--transition)", textAlign:"center",
        borderRadius:"var(--radius)"
      }}
      onMouseEnter={e => {
        if (status !== "loading") {
          e.currentTarget.style.borderColor = accentColor;
          e.currentTarget.style.background  = `${accentColor}08`;
        }
      }}
      onMouseLeave={e => {
        if (status !== "loading" && !isDragActive) {
          e.currentTarget.style.borderColor = `${accentColor}40`;
          e.currentTarget.style.background  = "rgba(76,155,248,0.02)";
        }
      }}
      >
        <input {...getInputProps()} />

        {status === "loading" ? (
          <>
            <div style={{
              width:"36px", height:"36px",
              border:"3px solid var(--border2)",
              borderTopColor: accentColor,
              borderRadius:"50%",
              animation:"spin 0.8s linear infinite"
            }} />
            <div style={{
              fontFamily:"var(--font-body)", fontSize:"16px",
              fontWeight:600, color:"var(--text)"
            }}>
              Analysing packets...
            </div>
            <div style={{
              width:"220px", height:"4px",
              background:"var(--border2)", borderRadius:"2px", overflow:"hidden"
            }}>
              <div style={{
                height:"100%", width:`${progress}%`,
                background:accentColor, transition:"width 0.3s ease",
                borderRadius:"2px"
              }} />
            </div>
            <div style={{
              fontFamily:"var(--font-mono)", fontSize:"13px",
              color:"var(--muted)"
            }}>{progress}%</div>
          </>
        ) : (
          <>
            <div style={{
              color: isDragActive ? accentColor : "var(--muted)",
              transition:"color var(--transition)"
            }}>
              <IconUpload />
            </div>
            <div style={{
              fontFamily:"var(--font-body)", fontSize:"17px",
              fontWeight:600, color:"var(--text)", letterSpacing:"-0.01em"
            }}>
              {isDragActive ? "Drop to analyse" : "Drop a PCAP file here"}
            </div>
            <div style={{
              fontFamily:"var(--font-body)", fontSize:"14px",
              color:"var(--muted)"
            }}>
              or click to browse your files
            </div>
            <div style={{ display:"flex", gap:"8px" }}>
              {[".PCAP", ".PCAPNG"].map(f => (
                <span key={f} style={{
                  fontFamily:"var(--font-mono)", fontSize:"13px",
                  padding:"3px 10px",
                  border:`1px solid ${accentColor}60`,
                  color:accentColor, letterSpacing:"0.03em",
                  borderRadius:"var(--radius)"
                }}>{f}</span>
              ))}
            </div>
          </>
        )}
      </div>

      {status === "error" && (
        <div style={{
          marginTop:"10px", padding:"12px 16px",
          border:"1px solid var(--red)", background:"rgba(224,82,82,0.06)",
          fontFamily:"var(--font-mono)", fontSize:"13px",
          color:"var(--red)", borderRadius:"var(--radius)"
        }}>
          Error: {error}
        </div>
      )}
    </div>
  );
}
