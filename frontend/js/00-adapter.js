/* ===== Data adapter: Flask API shapes -> what the console draws. Pure functions, no DOM, no network.
   Nothing here invents data: every node, edge and path comes from GET /graph (built from the latest snapshot). ===== */
(function (root) {
  "use strict";
  const KIND = { internet: "internet", ec2: "ec2", role: "role", bucket: "s3" };
  const SEV = { CRITICAL: "CRITICAL", HIGH: "HIGH", MEDIUM: "MEDIUM", LOW: "LOW", INFORMATIONAL: "INFO", INFO: "INFO" };
  const sev = s => SEV[String(s || "").toUpperCase()] || "INFO";
  const mapId = id => id.startsWith("bucket:") ? "s3:" + id.slice(7) : id;
  const kindOf = id => id.split(":")[0];

  function portsText(rules) {
    const out = [];
    (rules || []).forEach(r => {
      if (r.protocol === "-1") out.push("all traffic");
      else out.push(r.from_port === r.to_port ? (r.protocol || "tcp") + "/" + r.from_port : (r.protocol || "tcp") + "/" + r.from_port + "-" + r.to_port);
    });
    return [...new Set(out)].join(", ");
  }

  /* graphResp = GET /graph. Returns {snapshotId, nodes[], edges[], paths[], warnings[]} */
  function buildView(g) {
    const els = (g && g.elements) || { nodes: [], edges: [] };
    const raw = {}; els.nodes.forEach(n => raw[n.data.id] = n.data);
    const sgGate = {};            // sg id -> {id,label,rules,admin}
    const internetToSg = new Set();
    els.edges.forEach(e => {
      const d = e.data;
      if (d.type === "ingress_open" && raw[d.target] && raw[d.target].kind === "sg") {
        internetToSg.add(d.target);
        sgGate[d.target] = { id: d.target.slice(3), label: raw[d.target].label, rules: d.rules || [], admin: !!d.admin_port, ports: portsText(d.rules) };
      }
    });
    const nodes = [], edges = [], seen = new Set(), eseen = {};
    els.nodes.forEach(n => {
      const d = n.data, k = KIND[d.kind]; if (!k) return;   // sg nodes become link gates, not nodes
      const id = mapId(d.id); if (seen.has(id)) return; seen.add(id);
      nodes.push({ id, kind: k, label: d.label || id.split(":").slice(1).join(":") || "Internet", raw: d, onPath: !!d.on_attack_path, tags: tagsFor(d) });
    });
    const addEdge = (a, b, type, extra) => {
      const key = a + ">" + b; if (eseen[key]) { Object.assign(eseen[key], mergeExtra(eseen[key], extra)); return; }
      const e = Object.assign({ a, b, type, hot: false }, extra || {}); eseen[key] = e; edges.push(e);
    };
    const mergeExtra = (old, ex) => { const o = {}; if (ex && ex.gates) o.gates = (old.gates || []).concat(ex.gates); return o; };
    els.edges.forEach(e => {
      const d = e.data;
      if (d.type === "ingress_open") return;                         // folded into internet -> ec2 below
      if (d.type === "attached") {                                   // sg -> ec2 (only drawn when the sg is open to the world)
        if (!internetToSg.has(d.source)) return;
        addEdge("internet", d.target, "exposed", { gates: [sgGate[d.source]] }); return;
      }
      if (d.type === "runs_as") addEdge(d.source, d.target, "runs_as");
      else if (d.type === "can_access") addEdge(d.source, mapId(d.target), "can_access", { levels: d.levels || [], policies: d.policies || [], conditional: !!d.conditional, allBuckets: !!d.all_buckets });
      else if (d.type === "public_access") addEdge("internet", mapId(d.target), "public_access", { via: d.via || [] });
    });
    edges.forEach(e => { if (e.gates) { e.ports = e.gates.map(x => x.ports).filter(Boolean).join(", "); e.admin = e.gates.some(x => x.admin); } });
    const paths = (g.paths || []).map(p => {
      const ns = p.nodes.filter(n => !n.startsWith("sg:")).map(mapId);
      return { id: p.id, nodes: ns, score: p.path_score, severity: sev(p.path_severity), description: p.description, exposure: p.exposure,
               target: mapId(p.target), breakdown: p.score_breakdown, access: p.access_levels, sensitivity: p.sensitivity, fixes: p.fix_candidates || [] };
    });
    const eIdx = {}; edges.forEach(e => eIdx[e.a + ">" + e.b] = e);
    paths.forEach(p => p.nodes.slice(1).forEach((b, i) => { const e = eIdx[p.nodes[i] + ">" + b]; if (e) { e.hot = true; if (!e.sev || rank(p.severity) > rank(e.sev)) { e.sev = p.severity; e.score = Math.max(e.score || 0, p.score); } } }));
    const onPath = new Set(paths.flatMap(p => p.nodes));
    nodes.forEach(n => n.onPath = onPath.has(n.id));
    nodes.forEach(n => { if (n.onPath) { const worst = paths.filter(p => p.nodes.includes(n.id)).sort((x, y) => y.score - x.score)[0]; n.sev = worst && worst.severity; } });
    return { snapshotId: g.snapshot_id, nodes, edges, paths, warnings: g.warnings || [] };
  }
  const RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }, rank = s => RANK[s] || 0;

  function tagsFor(d) {
    const T = [];
    if (d.kind === "ec2") { if (d.internet_routable) T.push(["PUBLIC", "#d9954a"]); else if (d.public_ip) T.push(["NO ROUTE", "#7d93c9"]); if (d.state && d.state !== "running") T.push([String(d.state).toUpperCase(), "#7d93c9"]); }
    if (d.kind === "bucket") { if (d.is_public) T.push(["PUBLIC", "#d9596b"]); else if (d.public_but_blocked) T.push(["BLOCKED", "#4cae8e"]); if (d.sensitivity === "high") T.push(["SENSITIVE", "#d8b36a"]); }
    return T;
  }

  /* Human text for a link (gate label on internet -> ec2 etc.) */
  function edgeLabel(e) {
    if (e.type === "exposed") return e.ports || "open";
    if (e.type === "public_access") return "public " + (e.via || []).join("+");
    if (e.type === "can_access") return (e.levels || []).join("/") + (e.allBuckets ? " (all buckets)" : "");
    return "";
  }

  /* /incidents/<id> -> shape used by the incident panel */
  function mapIncident(x) {
    const risk = x.risk || {};
    return {
      id: x.incident_id, title: x.title, status: x.status, sev: sev(x.severity), score: risk.score || 0, level: risk.level, breakdown: risk.breakdown || {},
      explanation: x.explanation, impact: x.impact, actions: x.recommended_actions || [], timeline: x.timeline || [], diff: x.diff || [],
      affected: x.affected_resources || [], changes: x.related_changes || [], mitre: x.mitre || [], reasons: risk.reasons || [],
      verification: x.verification, remediation: x.remediation_actions || [], fix: x.recommended_fix || [], delta: x.attack_path_delta || {},
      first: x.first_event_time, last: x.last_event_time, nodes: (x.meta && x.meta.resource_nodes || []).map(mapId), meta: x.meta || {}
    };
  }
  const ACTIVE = ["open", "under_review", "in_progress"];
  const isActive = s => ACTIVE.includes(s);
  const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const api = { buildView, edgeLabel, mapIncident, mapId, portsText, sev, rank, isActive, esc, tagsFor, kindOf };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.CCIAdapter = api;
})(typeof window !== "undefined" ? window : globalThis);
