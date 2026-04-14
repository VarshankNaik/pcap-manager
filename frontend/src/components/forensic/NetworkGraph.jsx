import { useRef, useEffect, useState, useCallback } from "react";
import { useAnalysis } from "../../hooks/useAnalysis";
import { useMode }     from "../../context/ModeContext";

/* ── helpers ── */
const Spinner = ({ label = "Loading..." }) => (
  <div style={{ textAlign:"center", padding:"60px", fontFamily:"var(--font-body)", fontSize:"14px", color:"var(--muted)" }}>
    <div style={{ width:"28px", height:"28px", border:"2px solid var(--border2)", borderTopColor:"var(--accent)", borderRadius:"50%", animation:"spin 0.8s linear infinite", margin:"0 auto 14px" }}/>
    {label}
  </div>
);

/* ── colours ── */
const NODE_FLAGGED    = "#e05252";
const NODE_SUSPICIOUS = "#e8823a";
const NODE_NORMAL     = "#4c9bf8";
const EDGE_FLAGGED    = "rgba(224,82,82,0.4)";
const EDGE_NORMAL     = "rgba(76,155,248,0.15)";

/* ── physics constants ── */
const REPULSION  = 5000;
const SPRING_LEN = 110;
const SPRING_K   = 0.018;
const DAMPING    = 0.80;
const GRAVITY    = 0.005;

function runTick(nodes, edges, W, H, cool) {
  const nodeMap = new Map(nodes.map(n => [n.id, n]));

  /* repulsion */
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const dx = nodes[j].x - nodes[i].x;
      const dy = nodes[j].y - nodes[i].y;
      const d2 = dx * dx + dy * dy || 1;
      const d  = Math.sqrt(d2);
      const f  = (REPULSION / d2) * cool;
      const ux = dx / d, uy = dy / d;
      nodes[i].vx -= ux * f;  nodes[i].vy -= uy * f;
      nodes[j].vx += ux * f;  nodes[j].vy += uy * f;
    }
  }

  /* spring attraction along edges */
  edges.forEach(e => {
    const a = nodeMap.get(e.src), b = nodeMap.get(e.dst);
    if (!a || !b) return;
    const dx = b.x - a.x, dy = b.y - a.y;
    const d  = Math.sqrt(dx * dx + dy * dy) || 1;
    const f  = (d - SPRING_LEN) * SPRING_K * cool;
    const ux = dx / d, uy = dy / d;
    a.vx += ux * f;  a.vy += uy * f;
    b.vx -= ux * f;  b.vy -= uy * f;
  });

  /* centre gravity + integrate */
  nodes.forEach(n => {
    n.vx += (W / 2 - n.x) * GRAVITY;
    n.vy += (H / 2 - n.y) * GRAVITY;
    n.vx *= DAMPING;
    n.vy *= DAMPING;
    n.x = Math.max(n.r + 6, Math.min(W - n.r - 6, n.x + n.vx));
    n.y = Math.max(n.r + 6, Math.min(H - n.r - 6, n.y + n.vy));
  });
}

export default function TabNetworkGraph() {
  const { fetchFlows, flowsData, fetchAlerts, alertsData, loading } = useAnalysis();
  const { alertsData: cachedAlerts } = useMode();
  const canvasRef  = useRef(null);
  const stateRef   = useRef({ nodes: [], edges: [], flagged: new Set(), suspicious: new Set() });
  const frameRef   = useRef(null);
  const tickRef    = useRef(0);

  const [ready,        setReady]        = useState(false);
  const [selectedNode, setSelectedNode] = useState(null);
  const [tooltip,      setTooltip]      = useState(null); // { x, y, id }
  const [nodeCount,    setNodeCount]    = useState(0);
  const [edgeCount,    setEdgeCount]    = useState(0);

  /* fetch data */
  useEffect(() => {
    fetchFlows();
    if (!cachedAlerts) fetchAlerts();
  }, []);

  /* build graph once data arrives */
  useEffect(() => {
    if (!flowsData) return;
    const canvas = canvasRef.current;
    if (!canvas) return;

    const W = canvas.clientWidth  || 900;
    const H = canvas.clientHeight || 520;

    const flows  = flowsData.flows || [];
    const alerts = (cachedAlerts || alertsData)?.alerts || [];

    /* classify IPs by severity */
    const flagged    = new Set();
    const suspicious = new Set();
    alerts.forEach(a => {
      const sip = a.evidence?.source_ip;
      const tip = a.evidence?.target_ip;
      if (a.severity === "HIGH") {
        if (sip) flagged.add(sip);
        if (tip) flagged.add(tip);
      } else if (a.severity === "MEDIUM") {
        if (sip) suspicious.add(sip);
      }
    });

    /* build nodes */
    const nodeMap = new Map();
    const outDeg  = new Map();
    flows.slice(0, 100).forEach(f => {
      outDeg.set(f.src_ip, (outDeg.get(f.src_ip) || 0) + 1);
      [f.src_ip, f.dst_ip].forEach(ip => {
        if (ip && !nodeMap.has(ip)) {
          nodeMap.set(ip, {
            id: ip,
            x:  W / 2 + (Math.random() - 0.5) * 240,
            y:  H / 2 + (Math.random() - 0.5) * 160,
            vx: 0, vy: 0, r: 7,
          });
        }
      });
    });

    /* scale radius by out-degree */
    nodeMap.forEach((n, ip) => {
      n.r = Math.min(18, 6 + (outDeg.get(ip) || 0) * 1.4);
    });

    /* build edges */
    const edges = flows.slice(0, 100).map(f => ({
      src:    f.src_ip,
      dst:    f.dst_ip,
      weight: Math.log1p(f.packet_count || 1),
      flagged: flagged.has(f.src_ip) || flagged.has(f.dst_ip),
    }));

    stateRef.current = { nodes: Array.from(nodeMap.values()), edges, flagged, suspicious };
    tickRef.current  = 0;
    setNodeCount(nodeMap.size);
    setEdgeCount(edges.length);
    setReady(true);
  }, [flowsData, alertsData, cachedAlerts]);

  /* canvas render loop */
  useEffect(() => {
    if (!ready || !canvasRef.current) return;
    const canvas = canvasRef.current;
    const ctx    = canvas.getContext("2d");

    const resize = () => {
      canvas.width  = canvas.clientWidth;
      canvas.height = canvas.clientHeight;
    };
    resize();
    window.addEventListener("resize", resize);

    const getColor = id => {
      const { flagged, suspicious } = stateRef.current;
      if (flagged.has(id))    return NODE_FLAGGED;
      if (suspicious.has(id)) return NODE_SUSPICIOUS;
      return NODE_NORMAL;
    };

    const draw = () => {
      const W = canvas.width, H = canvas.height;
      const { nodes, edges } = stateRef.current;
      const nodeMap = new Map(nodes.map(n => [n.id, n]));

      /* physics — cool down after 300 ticks */
      const cool = Math.max(0.05, 1 - tickRef.current / 300);
      if (tickRef.current < 350) {
        runTick(nodes, edges, W, H, cool);
        tickRef.current++;
      }

      /* clear */
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = "#080c14";
      ctx.fillRect(0, 0, W, H);

      /* edges */
      edges.forEach(e => {
        const a = nodeMap.get(e.src), b = nodeMap.get(e.dst);
        if (!a || !b) return;
        ctx.strokeStyle = e.flagged ? EDGE_FLAGGED : EDGE_NORMAL;
        ctx.lineWidth   = Math.min(4, e.weight * 0.7);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      });

      /* nodes */
      nodes.forEach(n => {
        const color = getColor(n.id);

        /* soft glow */
        const g = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 2.8);
        g.addColorStop(0, color + "50");
        g.addColorStop(1, "transparent");
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r * 2.8, 0, Math.PI * 2);
        ctx.fillStyle = g;
        ctx.fill();

        /* circle */
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle   = color + "cc";
        ctx.fill();
        ctx.strokeStyle = color;
        ctx.lineWidth   = 1.5;
        ctx.stroke();

        /* label for big nodes */
        if (n.r >= 10) {
          ctx.fillStyle  = "rgba(255,255,255,0.82)";
          ctx.font       = `${Math.round(n.r * 0.9)}px "JetBrains Mono", monospace`;
          ctx.textAlign  = "center";
          ctx.fillText(n.id, n.x, n.y + n.r + n.r * 0.9 + 2);
        }
      });

      frameRef.current = requestAnimationFrame(draw);
    };

    frameRef.current = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(frameRef.current);
      window.removeEventListener("resize", resize);
    };
  }, [ready]);

  /* click → select node */
  const handleClick = useCallback(e => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const { nodes, flagged, suspicious } = stateRef.current;
    const hit = nodes.find(n => Math.hypot(n.x - mx, n.y - my) <= n.r + 5);
    if (hit) {
      const flows    = flowsData?.flows || [];
      const outflows = flows.filter(f => f.src_ip === hit.id);
      const inflows  = flows.filter(f => f.dst_ip === hit.id);
      setSelectedNode({
        id:        hit.id,
        flagged:   flagged.has(hit.id),
        suspicious: suspicious.has(hit.id),
        outDeg:    outflows.length,
        inDeg:     inflows.length,
        topPeers:  [...new Set(outflows.map(f => f.dst_ip))].slice(0, 4),
        totalPkts: outflows.reduce((a, f) => a + (f.packet_count || 0), 0),
      });
    } else {
      setSelectedNode(null);
    }
  }, [flowsData]);

  /* mousemove → tooltip */
  const handleMouseMove = useCallback(e => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const { nodes } = stateRef.current;
    const hit = nodes.find(n => Math.hypot(n.x - mx, n.y - my) <= n.r + 5);
    if (hit) {
      canvas.style.cursor = "pointer";
      setTooltip({ x: e.clientX - rect.left, y: e.clientY - rect.top - 36, id: hit.id });
    } else {
      canvas.style.cursor = "crosshair";
      setTooltip(null);
    }
  }, []);

  /* ── render ── */
  if (loading.flows) return <Spinner label="Loading flows..." />;
  if (!flowsData)    return (
    <div style={{ padding:"40px", color:"var(--muted)", fontFamily:"var(--font-body)", fontSize:"14px" }}>
      No PCAP loaded. Upload a file first to see the network graph.
    </div>
  );
  if ((flowsData.flows || []).length === 0) return (
    <div style={{ padding:"40px", color:"var(--muted)", fontFamily:"var(--font-body)", fontSize:"14px" }}>
      No flow data in this capture.
    </div>
  );

  const statusColor = selectedNode
    ? (selectedNode.flagged ? NODE_FLAGGED : selectedNode.suspicious ? NODE_SUSPICIOUS : NODE_NORMAL)
    : null;

  return (
    <div style={{ display:"flex", flexDirection:"column", height:"calc(100vh - 120px)", overflow:"hidden" }}>

      {/* ── Legend bar ── */}
      <div style={{
        display:"flex", alignItems:"center", gap:"20px",
        padding:"10px 20px", borderBottom:"1px solid var(--border)",
        background:"var(--surface)", flexShrink:0, flexWrap:"wrap"
      }}>
        {[
          [NODE_FLAGGED,    "Flagged (High)"],
          [NODE_SUSPICIOUS, "Suspicious (Medium)"],
          [NODE_NORMAL,     "Normal"],
        ].map(([c, l]) => (
          <div key={l} style={{ display:"flex", alignItems:"center", gap:"7px" }}>
            <div style={{ width:"10px", height:"10px", borderRadius:"50%", background:c, flexShrink:0 }} />
            <span style={{ fontFamily:"var(--font-body)", fontSize:"13px", color:"var(--text-dim)" }}>{l}</span>
          </div>
        ))}
        <div style={{ display:"flex", alignItems:"center", gap:"7px" }}>
          <div style={{ width:"28px", height:"2px", background:"rgba(76,155,248,0.4)", flexShrink:0 }} />
          <span style={{ fontFamily:"var(--font-body)", fontSize:"13px", color:"var(--text-dim)" }}>Edge (thicker = more traffic)</span>
        </div>
        <span style={{
          marginLeft:"auto", fontFamily:"var(--font-mono)", fontSize:"12px", color:"var(--muted)"
        }}>{nodeCount} nodes · {edgeCount} edges</span>
      </div>

      {/* ── Canvas ── */}
      <div style={{ flex:1, position:"relative", overflow:"hidden" }}>
        <canvas
          ref={canvasRef}
          onClick={handleClick}
          onMouseMove={handleMouseMove}
          style={{ width:"100%", height:"100%", display:"block" }}
        />

        {/* hover tooltip */}
        {tooltip && (
          <div style={{
            position:"absolute", left:tooltip.x + 12, top:tooltip.y,
            background:"var(--surface2)", border:"1px solid var(--border2)",
            padding:"5px 10px", borderRadius:"var(--radius)", pointerEvents:"none",
            fontFamily:"var(--font-mono)", fontSize:"12px", color:"var(--accent)",
            whiteSpace:"nowrap", zIndex:10
          }}>
            {tooltip.id}
          </div>
        )}
      </div>

      {/* ── IP Detail panel ── */}
      {selectedNode && (
        <div style={{
          flexShrink:0, borderTop:`2px solid ${statusColor}`,
          background:"var(--surface)", padding:"16px 24px"
        }}>
          <div style={{ display:"flex", alignItems:"center", marginBottom:"12px", gap:"12px" }}>
            <div style={{ width:"8px", height:"8px", borderRadius:"50%", background:statusColor, flexShrink:0 }} />
            <span style={{ fontFamily:"var(--font-mono)", fontSize:"13px", color:"var(--accent)" }}>
              IP Detail — {selectedNode.id}
            </span>
            <span style={{
              fontFamily:"var(--font-mono)", fontSize:"11px", padding:"2px 8px",
              color:statusColor, border:`1px solid ${statusColor}`,
              background:`${statusColor}15`, borderRadius:"var(--radius)"
            }}>
              {selectedNode.flagged ? "FLAGGED (HIGH)" : selectedNode.suspicious ? "SUSPICIOUS" : "Normal"}
            </span>
            <button
              onClick={() => setSelectedNode(null)}
              style={{
                marginLeft:"auto", background:"transparent", border:"none",
                color:"var(--muted)", cursor:"pointer", fontSize:"18px", lineHeight:1
              }}
            >×</button>
          </div>

          <div style={{ display:"grid", gridTemplateColumns:"repeat(4, 1fr)", gap:"12px" }}>
            {[
              ["IP Address",      selectedNode.id,                "var(--accent)"],
              ["Outbound flows",  `${selectedNode.outDeg}`,       "var(--text)"],
              ["Inbound flows",   `${selectedNode.inDeg}`,        "var(--text)"],
              ["Packets sent",    `${selectedNode.totalPkts.toLocaleString()}`, "var(--text)"],
            ].map(([label, val, color]) => (
              <div key={label} style={{
                background:"var(--bg)", border:"1px solid var(--border)",
                padding:"12px 16px", borderRadius:"var(--radius)"
              }}>
                <div style={{
                  fontFamily:"var(--font-body)", fontSize:"11px", fontWeight:600,
                  color:"var(--muted)", textTransform:"uppercase", letterSpacing:"0.05em",
                  marginBottom:"5px"
                }}>{label}</div>
                <div style={{
                  fontFamily:"var(--font-mono)", fontSize:"14px", color,
                  wordBreak:"break-all"
                }}>{val}</div>
              </div>
            ))}
          </div>

          {selectedNode.topPeers.length > 0 && (
            <div style={{ marginTop:"12px" }}>
              <div style={{
                fontFamily:"var(--font-body)", fontSize:"11px", fontWeight:600,
                color:"var(--muted)", textTransform:"uppercase", letterSpacing:"0.05em",
                marginBottom:"8px"
              }}>Top peers</div>
              <div style={{ display:"flex", gap:"8px", flexWrap:"wrap" }}>
                {selectedNode.topPeers.map(peer => (
                  <span key={peer} style={{
                    fontFamily:"var(--font-mono)", fontSize:"12px",
                    padding:"3px 10px", background:"var(--accent-dim)",
                    border:"1px solid var(--border2)", color:"var(--accent)",
                    borderRadius:"var(--radius)"
                  }}>{peer}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
