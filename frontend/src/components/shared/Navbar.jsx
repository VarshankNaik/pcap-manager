import { useNavigate, useLocation } from "react-router-dom";

export default function Navbar() {
  const navigate = useNavigate();
  const loc      = useLocation();
  const active   = loc.pathname === "/"                   ? "home"
                 : loc.pathname.startsWith("/forensic")  ? "forensic"
                 : loc.pathname.startsWith("/cases")     ? "cases"
                 : "home";

  return (
    <nav style={{
      position:"fixed", top:0, left:0, right:0, zIndex:200,
      display:"flex", alignItems:"center", justifyContent:"space-between",
      padding:"0 40px", height:"58px",
      background:"rgba(14,17,23,0.95)",
      backdropFilter:"blur(12px)",
      borderBottom:"1px solid var(--border)"
    }}>
      {/* Logo */}
      <a onClick={() => navigate("/")} style={{
        display:"flex", alignItems:"center", gap:"10px",
        fontFamily:"var(--font-body)", fontSize:"16px", fontWeight:700,
        color:"var(--text)", textDecoration:"none", cursor:"pointer",
        letterSpacing:"-0.02em"
      }}>
        <div style={{
          width:"28px", height:"28px",
          background:"var(--accent)",
          display:"grid", placeItems:"center",
          borderRadius:"6px", flexShrink:0
        }}>
          <svg width="14" height="14" viewBox="0 0 14 14" fill="none">
            <circle cx="7" cy="7" r="5.5" stroke="white" strokeWidth="1.5"/>
            <path d="M7 3.5v3.5l2 2" stroke="white" strokeWidth="1.5" strokeLinecap="round"/>
          </svg>
        </div>
        <span>TraceX</span>
      </a>

      {/* Nav links */}
      <div style={{ display:"flex", gap:"2px" }}>
        {[
          { label:"Home",          path:"/"         },
          { label:"Analysis",      path:"/forensic" },
          { label:"Cases",         path:"/cases"    },
        ].map(({ label, path }) => {
          const isActive = path === "/"          ? active === "home"
                         : path === "/forensic"  ? active === "forensic"
                         : active === "cases";
          return (
            <button key={label} onClick={() => navigate(path)} style={{
              padding:"6px 16px",
              fontFamily:"var(--font-body)", fontSize:"14px", fontWeight: isActive ? 500 : 400,
              color:      isActive ? "var(--text)"    : "var(--muted)",
              background: isActive ? "var(--surface)" : "transparent",
              border:     isActive ? "1px solid var(--border)" : "1px solid transparent",
              borderRadius:"var(--radius)",
              cursor:"pointer", transition:"all var(--transition)"
            }}
            onMouseEnter={e => { if (!isActive) { e.target.style.color="var(--text-dim)"; }}}
            onMouseLeave={e => { if (!isActive) { e.target.style.color="var(--muted)"; }}}
            >{label}</button>
          );
        })}
      </div>

      {/* CTA */}
      <button onClick={() => navigate("/forensic")} style={{
        fontFamily:"var(--font-body)", fontSize:"14px", fontWeight:500,
        padding:"8px 20px",
        background:"var(--accent)", color:"#fff",
        border:"none", borderRadius:"var(--radius)",
        cursor:"pointer", transition:"all var(--transition)",
        letterSpacing:"-0.01em"
      }}
      onMouseEnter={e => e.target.style.filter="brightness(1.1)"}
      onMouseLeave={e => e.target.style.filter="brightness(1)"}
      >Open Analysis</button>
    </nav>
  );
}
