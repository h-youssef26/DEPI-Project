/* ===== Dynamic layouts for the four graph views. Positions are computed from the nodes that actually exist
   (no fixed node list). Canvas is 700 wide; height grows when a tier needs more rows. Pure functions. ===== */
(function (root) {
  "use strict";
  const W = 700, H0 = 470, TIER = { internet: 0, ec2: 1, role: 2, s3: 3 };
  const tierOf = n => TIER[n.kind] != null ? TIER[n.kind] : 3;
  const f1 = n => Math.round(n * 10) / 10, rad = d => d * Math.PI / 180;
  const byTier = nodes => { const t = [[], [], [], []]; nodes.forEach(n => t[tierOf(n)].push(n)); t.forEach(a => a.sort((x, y) => x.id < y.id ? -1 : 1)); return t; };

  /* spread n items over [lo,hi]; wraps into staggered sub-rows if they would be closer than `min` */
  function spread(n, lo, hi, min) {
    const cap = Math.max(1, Math.floor((hi - lo) / min) + 1), rows = Math.ceil(n / cap), out = [];
    for (let i = 0; i < n; i++) {
      const r = Math.floor(i / cap), inRow = Math.min(cap, n - r * cap), k = i - r * cap;
      out.push({ t: inRow === 1 ? (lo + hi) / 2 : lo + (hi - lo) * k / (inRow - 1) + (r % 2 ? min / 2 : 0), r });
    }
    return { pts: out, rows };
  }

  function funnel(nodes) {               // tiers are rows, top to bottom
    const t = byTier(nodes), pos = {}; let y = 62, extra = 0;
    t.forEach((arr, ti) => {
      if (!arr.length) return;
      const s = spread(arr.length, 70, 630, 78);
      arr.forEach((n, i) => pos[n.id] = [f1(s.pts[i].t), f1(y + s.pts[i].r * 62)]);
      y += 83 + (s.rows - 1) * 62; extra = y;
    });
    return { pos, height: Math.max(H0, extra + 70) };
  }
  function signal(nodes) {               // tiers are lanes, left to right; a crowded lane makes the canvas taller
    const t = byTier(nodes), X = [66, 205, 350, 500], pos = {}, most = Math.max(1, ...t.map(a => a.length));
    const step = most * 62 > 346 ? 62 : 346 / Math.max(1, most - 1), height = Math.max(H0, Math.round(62 + (most - 1) * 62 + 70));
    t.forEach((arr, ti) => arr.forEach((n, i) => {
      const y = arr.length === 1 ? (height > H0 ? 62 : 235) : (most * 62 > 346 ? 62 + 62 * i : 62 + (346 / (arr.length - 1)) * i);
      pos[n.id] = [f1(X[ti]), f1(y)];
    }));
    return { pos, height };
  }
  function radar(nodes) {                // tiers are rings, untrusted outside, crown jewels in the core
    const t = byTier(nodes), R = [200, 150, 110, 58], P = (r, th) => [f1(350 + 1.45 * r * Math.cos(rad(th))), f1(235 + r * Math.sin(rad(th)))], pos = {};
    const OFF = [180, -125, -35, 70];
    t.forEach((arr, ti) => {
      let left = arr.slice(), ring = 0;
      while (left.length) {
        const r = Math.max(30, R[ti] - ring * 24 * (ti === 3 ? 1.4 : 1)), cap = Math.max(1, Math.floor(2 * Math.PI * r * 1.25 / 62));
        const take = left.splice(0, ti === 0 ? left.length : cap), step = ti === 0 ? 40 : 360 / take.length;
        take.forEach((n, i) => pos[n.id] = P(r, OFF[ti] + i * step + (ring % 2 ? step / 2 : 0)));
        ring++;
      }
    });
    return { pos, height: H0 };
  }
  function hex(nodes) {                  // tiers are hex columns
    const HX = c => 58 + 69 * c, HY = (c, r) => (c % 2 ? 80 : 40) + 79.7 * r, t = byTier(nodes), C = [0, 2, 5, 8], pos = {};
    t.forEach((arr, ti) => {
      const per = 5;
      arr.forEach((n, i) => {
        const c = C[ti] + (Math.floor(i / per) ? (ti === 3 ? -1 : 1) : 0) * Math.floor(i / per), k = i % per, inCol = Math.min(per, arr.length - Math.floor(i / per) * per);
        const row = inCol === 1 ? 2 : Math.round(4 * k / (inCol - 1));
        pos[n.id] = [Math.round(HX(c)), Math.round(HY(c, row))];
      });
    });
    return { pos, height: H0 };
  }
  const STYLES = { zones: funnel, blue: signal, radar: radar, min: hex };
  function compute(style, nodes) {
    const dense = nodes.length > 24 && (style === "radar" || style === "min");   // rings / hex cells cannot hold this many: use the tier rows
    const r = dense ? funnel(nodes) : (STYLES[style] || radar)(nodes); r.dense = dense; return r;
  }
  const api = { compute, tierOf, W, H0 };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.CCILayout = api;
})(typeof window !== "undefined" ? window : globalThis);
