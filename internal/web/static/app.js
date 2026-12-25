"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
const SEV_COLORS = {
  CRITICAL: "#ef5350",
  HIGH: "#f59e0b",
  MEDIUM: "#eab308",
  LOW: "#60a5fa",
  INFO: "#94a3b8",
};
const KIND_COLORS = {
  file: "#60a5fa",
  hash: "#94a3b8",
  secret_fp: "#ef5350",
  agent_session: "#c084fc",
  electron_app: "#f59e0b",
  workflow: "#34d399",
  host: "#38bdf8",
  ip: "#fb923c",
  domain: "#a3e635",
  event: "#f472b6",
  user: "#2dd4bf",
  process: "#facc15",
  package: "#fb7185",
  cve: "#f87171",
};

let state = {
  snap: null,
  skills: [],
  plan: [],
  correlations: [],
  chains: null,
  timeline: [],
  timelineReport: null,
  attack: [],
  nodeById: new Map(),
  highlightNodeIds: new Set(),
  view: "chains",
};

function el(tag, attrs, text) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  }
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs, text) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  }
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clip(s, n) {
  const str = String(s || "");
  return str.length > n ? str.slice(0, n - 1) + "\u2026" : str;
}

function inspect(title, pairs) {
  const body = document.getElementById("inspector-body");
  body.textContent = "";
  const h = el("div", { class: "kv-v" }, title);
  h.style.fontWeight = "700";
  h.style.marginBottom = "10px";
  body.appendChild(h);
  for (const [k, v] of pairs) {
    const row = el("div", { class: "kv" });
    row.appendChild(el("div", { class: "kv-k" }, k));
    row.appendChild(el("div", { class: "kv-v" }, v === undefined || v === null || v === "" ? "-" : String(v)));
    body.appendChild(row);
  }
}

function describeLinkedNodes(ids) {
  if (!ids || !ids.length) return "-";
  return ids.map((id) => {
    const n = state.nodeById.get(id);
    return n ? `#${id} ${n.kind}:${n.label}` : `#${id}`;
  }).join(", ");
}

function factsTouchingNode(nodeId) {
  return (state.snap.facts || []).filter((f) => (f.linked_node_ids || []).includes(nodeId));
}

function filters() {
  return {
    q: document.getElementById("filter-search").value.trim().toLowerCase(),
    sev: document.getElementById("filter-sev").value,
    kind: document.getElementById("filter-kind").value,
  };
}

function filteredFacts(snap) {
  const f = filters();
  return (snap.facts || []).filter((it) => {
    if (f.sev !== "ALL" && it.severity !== f.sev) return false;
    if (f.q) {
      const hay = `${it.rule_id} ${it.title} ${it.detail || ""} ${it.source_path} ${it.anchor_ref} ${it.evidence_sha256}`.toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  });
}

function filteredNodes(snap) {
  const f = filters();
  return (snap.nodes || []).filter((n) => {
    if (f.kind !== "ALL" && n.kind !== f.kind) return false;
    if (f.q) {
      const hay = `${n.kind} ${n.key} ${n.label}`.toLowerCase();
      if (!hay.includes(f.q)) return false;
    }
    return true;
  });
}

function renderMetrics(snap) {
  const s = snap.summary;
  document.getElementById("case-title").textContent = `${s.case.name} (${s.case.target_path})`;
  const m = document.getElementById("metrics");
  m.textContent = "";
  const items = [
    ["Evidence", s.evidence_count],
    ["Entities", s.node_count],
    ["Edges", s.edge_count],
    ["Runs", s.run_count],
    ["Facts", s.fact_count],
    ["Chains", state.chains ? state.chains.chain_count : 0],
    ["Correlations", state.correlations.length],
    ["ATT&CK", state.attack.length],
    ["CRITICAL", (s.facts_by_severity || {}).CRITICAL || 0],
    ["HIGH", (s.facts_by_severity || {}).HIGH || 0],
  ];
  for (const [label, val] of items) {
    const box = el("div", { class: "metric" });
    box.appendChild(el("strong", null, val));
    box.appendChild(document.createTextNode(label));
    m.appendChild(box);
  }
}

function inspectFact(f) {
  state.highlightNodeIds = new Set(f.linked_node_ids || []);
  inspect(`Fact #${f.id} (${f.rule_id})`, [
    ["Severity", f.severity],
    ["Title", f.title],
    ["Detail", f.detail],
    ["Collector", `${f.skill_id} (run #${f.skill_run_id})`],
    ["Source Path", f.source_path],
    ["Anchor Ref", f.anchor_ref],
    ["Evidence SHA-256", f.evidence_sha256],
    ["Observed At", f.observed_at || f.created_at],
    ["Linked Entities", describeLinkedNodes(f.linked_node_ids)],
  ]);
  renderEntityGraph(state.snap);
}

function renderInvestigationGraph(snap) {
  const svg = document.getElementById("svg-investigation");
  svg.textContent = "";
  const hyps = snap.hypotheses || [];
  const runs = snap.skill_runs || [];
  const facts = filteredFacts(snap).slice(0, 60);

  const rowH = 54;
  const maxRows = Math.max(hyps.length, runs.length, facts.length, 4);
  const height = Math.max(540, 72 + maxRows * rowH);
  svg.setAttribute("viewBox", `0 0 1120 ${height}`);

  svg.appendChild(svgEl("text", { x: 24, y: 26, class: "col-header" }, `Hypotheses (${hyps.length})`));
  svg.appendChild(svgEl("text", { x: 380, y: 26, class: "col-header" }, `Skill Runs (${runs.length})`));
  svg.appendChild(svgEl("text", { x: 710, y: 26, class: "col-header" }, `Anchored Facts (${facts.length})`));

  const hPos = new Map();
  const rPos = new Map();
  const fPos = new Map();
  hyps.forEach((h, i) => hPos.set(h.id, { x: 24, y: 44 + i * rowH, w: 300, h: 42 }));
  runs.forEach((r, i) => rPos.set(r.id, { x: 380, y: 44 + i * rowH, w: 270, h: 42 }));
  facts.forEach((f, i) => fPos.set(f.id, { x: 710, y: 44 + i * rowH, w: 386, h: 42 }));

  for (const r of runs) {
    if (r.hypothesis_id && hPos.has(r.hypothesis_id)) {
      const a = hPos.get(r.hypothesis_id);
      const b = rPos.get(r.id);
      svg.appendChild(svgEl("path", { d: `M ${a.x + a.w} ${a.y + 21} C ${a.x + a.w + 30} ${a.y + 21}, ${b.x - 30} ${b.y + 21}, ${b.x} ${b.y + 21}`, class: "graph-edge" }));
    }
  }
  for (const f of facts) {
    if (rPos.has(f.skill_run_id)) {
      const a = rPos.get(f.skill_run_id);
      const b = fPos.get(f.id);
      svg.appendChild(svgEl("path", { d: `M ${a.x + a.w} ${a.y + 21} C ${a.x + a.w + 30} ${a.y + 21}, ${b.x - 30} ${b.y + 21}, ${b.x} ${b.y + 21}`, class: "graph-edge" }));
    }
  }

  for (const h of hyps) {
    const p = hPos.get(h.id);
    const g = svgEl("g", { class: "graph-node" });
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: p.w, height: p.h }));
    const barColor = h.status === "supported" ? "#34d399" : "#64748b";
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: 4, height: p.h, fill: barColor, stroke: "none" }));
    g.appendChild(svgEl("text", { x: p.x + 12, y: p.y + 18, class: "graph-label" }, clip(h.title, 38)));
    g.appendChild(svgEl("text", { x: p.x + 12, y: p.y + 33, class: "graph-sub" }, `${h.status} · ${h.source}`));
    g.addEventListener("click", () => inspect(`Hypothesis #${h.id}`, [
      ["Title", h.title],
      ["Status", h.status],
      ["Source", h.source],
      ["Rationale", h.rationale],
    ]));
    svg.appendChild(g);
  }

  for (const r of runs) {
    const p = rPos.get(r.id);
    const g = svgEl("g", { class: "graph-node" });
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: p.w, height: p.h }));
    const col = r.status === "FINDINGS" ? "#f59e0b" : r.status === "OK" ? "#34d399" : r.status === "UNAVAILABLE" ? "#64748b" : "#ef5350";
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: 4, height: p.h, fill: col, stroke: "none" }));
    g.appendChild(svgEl("text", { x: p.x + 12, y: p.y + 18, class: "graph-label" }, clip(r.skill_id, 32)));
    g.appendChild(svgEl("text", { x: p.x + 12, y: p.y + 33, class: "graph-sub" }, `${r.status} · exit ${r.exit_code} · ${(r.stdout_sha256 || "").slice(0, 10)}`));
    g.addEventListener("click", () => inspect(`Skill Run #${r.id}`, [
      ["Skill", `${r.skill_id} ${r.skill_version || ""}`],
      ["Status", `${r.status} (exit ${r.exit_code})`],
      ["Binary", r.binary_path],
      ["Binary SHA-256", r.binary_sha256],
      ["Args", (r.args || []).join(" ")],
      ["Stdout SHA-256", r.stdout_sha256],
      ["Error", r.error_text],
      ["Started", r.started_at],
    ]));
    svg.appendChild(g);
  }

  for (const f of facts) {
    const p = fPos.get(f.id);
    const g = svgEl("g", { class: "graph-node" });
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: p.w, height: p.h }));
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: 4, height: p.h, fill: SEV_COLORS[f.severity] || "#94a3b8", stroke: "none" }));
    g.appendChild(svgEl("text", { x: p.x + 12, y: p.y + 18, class: "graph-label" }, clip(`[${f.severity}] ${f.title}`, 50)));
    g.appendChild(svgEl("text", { x: p.x + 12, y: p.y + 33, class: "graph-sub" }, `${clip(f.anchor_ref, 28)} · sha:${f.evidence_sha256.slice(0, 10)}`));
    g.addEventListener("click", () => inspectFact(f));
    svg.appendChild(g);
  }
}

function renderEntityGraph(snap) {
  const svg = document.getElementById("svg-entities");
  svg.textContent = "";
  const nodes = filteredNodes(snap).slice(0, 100);
  const groups = new Map();
  for (const n of nodes) {
    if (!groups.has(n.kind)) groups.set(n.kind, []);
    groups.get(n.kind).push(n);
  }
  const layerOrder = ["cve", "package", "workflow", "electron_app", "file", "secret_fp", "process", "hash", "domain", "ip", "user", "host", "event"];
  const kinds = Array.from(groups.keys()).sort((a, b) => {
    const ia = layerOrder.indexOf(a);
    const ib = layerOrder.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.localeCompare(b);
  });

  // Use generous fixed column width so labels remain legible; pan/zoom handles wide graphs.
  const nodeW = 166;
  const colW = 204;
  const rowH = 48;
  const maxLen = Math.max(4, ...Array.from(groups.values()).map((a) => a.length));
  const height = Math.max(540, 76 + maxLen * rowH);
  const width = Math.max(1100, 40 + kinds.length * colW);
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", String(width));
  svg.setAttribute("height", String(height));

  const defs = svgEl("defs");
  const marker = svgEl("marker", { id: "cg-arrow", markerWidth: "6", markerHeight: "6", refX: "5", refY: "3", orient: "auto" });
  marker.appendChild(svgEl("path", { d: "M0,0 L6,3 L0,6 Z", fill: "#5fa8d3" }));
  defs.appendChild(marker);
  svg.appendChild(defs);

  const pos = new Map();
  kinds.forEach((k, ci) => {
    const x = 20 + ci * colW;
    svg.appendChild(svgEl("text", { x, y: 26, class: "col-header" }, `${k} (${groups.get(k).length})`));
    groups.get(k).forEach((n, ri) => {
      pos.set(n.id, { x, y: 44 + ri * rowH, w: nodeW, h: 36 });
    });
  });

  const adj = new Map();
  const edgeEls = [];
  for (const e of snap.edges || []) {
    if (!pos.has(e.src_node_id) || !pos.has(e.dst_node_id)) continue;
    const a = pos.get(e.src_node_id);
    const b = pos.get(e.dst_node_id);
    const line = svgEl("path", {
      d: `M ${a.x + a.w} ${a.y + 18} C ${a.x + a.w + 26} ${a.y + 18}, ${b.x - 26} ${b.y + 18}, ${b.x - 2} ${b.y + 18}`,
      class: "graph-edge",
      "marker-end": "url(#cg-arrow)",
    });
    const titleEl = svgEl("title", null, `${e.src_key || e.src_node_id} --${e.rel}--> ${e.dst_key || e.dst_node_id}`);
    line.appendChild(titleEl);
    svg.appendChild(line);
    edgeEls.push({ el: line, s: e.src_node_id, d: e.dst_node_id });
    if (!adj.has(e.src_node_id)) adj.set(e.src_node_id, new Set());
    if (!adj.has(e.dst_node_id)) adj.set(e.dst_node_id, new Set());
    adj.get(e.src_node_id).add(e.dst_node_id);
    adj.get(e.dst_node_id).add(e.src_node_id);
  }

  const nodeEls = new Map();
  const setHover = (nid) => {
    if (nid === null) {
      for (const ge of nodeEls.values()) ge.style.opacity = "1";
      for (const ee of edgeEls) {
        ee.el.style.opacity = "1";
        ee.el.style.stroke = "#394254";
      }
      return;
    }
    const nbrs = adj.get(nid) || new Set();
    for (const [id, ge] of nodeEls.entries()) {
      ge.style.opacity = (id === nid || nbrs.has(id)) ? "1" : "0.18";
    }
    for (const ee of edgeEls) {
      const hit = ee.s === nid || ee.d === nid;
      ee.el.style.opacity = hit ? "1" : "0.1";
      ee.el.style.stroke = hit ? "#5fa8d3" : "#394254";
    }
  };

  for (const n of nodes) {
    const p = pos.get(n.id);
    const cls = state.highlightNodeIds.has(n.id) ? "graph-node selected" : "graph-node";
    const g = svgEl("g", { class: cls });
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: p.w, height: p.h }));
    g.appendChild(svgEl("rect", { x: p.x, y: p.y, width: 4, height: p.h, fill: KIND_COLORS[n.kind] || "#94a3b8", stroke: "none" }));
    g.appendChild(svgEl("text", { x: p.x + 10, y: p.y + 22, class: "graph-label" }, clip(n.label, 21)));
    g.addEventListener("mouseenter", () => setHover(n.id));
    g.addEventListener("mouseleave", () => setHover(null));
    g.addEventListener("click", () => {
      const touching = factsTouchingNode(n.id).map((f) => `[${f.severity}] ${f.rule_id}: ${clip(f.title, 48)}`).join("\n");
      inspect(`Entity #${n.id} (${n.kind})`, [
        ["Key", n.key],
        ["Label", n.label],
        ["Metadata", JSON.stringify(n.meta || {})],
        ["Touching Facts", touching || "none"],
        ["First Seen", n.first_seen],
        ["Last Seen", n.last_seen],
      ]);
      const body = document.getElementById("inspector-body");
      const btn = el("button", { class: "btn trace-btn", type: "button" }, "Trace Blast Radius (2 hops)");
      btn.addEventListener("click", () => runTrace(`${n.kind}:${n.key}`));
      body.appendChild(btn);
    });
    svg.appendChild(g);
    nodeEls.set(n.id, g);
  }
}

function renderCorrelations() {
  const wrap = document.getElementById("correlations-wrap");
  wrap.textContent = "";
  if (!state.correlations.length) {
    wrap.appendChild(el("p", { class: "mono" }, "No multi-tool correlations fired for current evidence."));
    return;
  }
  const table = el("table");
  const hr = el("tr");
  for (const h of ["Severity", "Rule", "Title", "Anchor", "SHA-256"]) hr.appendChild(el("th", null, h));
  table.appendChild(el("thead")).appendChild(hr);
  const tbody = el("tbody");
  for (const f of state.correlations) {
    const tr = el("tr", { class: "clickable" });
    const tdSev = el("td", { class: "nw" });
    tdSev.appendChild(el("span", { class: `sev sev-${f.severity}` }, f.severity));
    tr.appendChild(tdSev);
    tr.appendChild(el("td", { class: "mono" }, f.rule_id));
    tr.appendChild(el("td", null, f.title));
    tr.appendChild(el("td", { class: "mono" }, f.anchor_ref));
    tr.appendChild(el("td", { class: "mono nw" }, f.evidence_sha256.slice(0, 12)));
    tr.addEventListener("click", () => inspectFact(f));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function renderTimeline() {
  const wrap = document.getElementById("timeline-wrap");
  wrap.textContent = "";
  const rep = state.timelineReport;
  if (rep) {
    const hero = el("div", { class: "collapse-hero" });
    const left = el("div");
    const dwellTxt = rep.dwell_human ? ` \u00b7 dwell=${rep.dwell_human}` : "";
    left.appendChild(el("strong", null, `${rep.observed_count || 0} observed \u00b7 ${rep.undated_count || 0} undated \u00b7 ${(rep.clusters || []).length} session cluster(s)${dwellTxt}`));
    if ((rep.phases || []).length) {
      left.appendChild(el("div", { class: "chain-meta", style: "margin:3px 0 0 0" }, "Kill-chain phases: " + rep.phases.map((p) => `${p.phase} (${p.count})`).join(" \u2192 ")));
    }
    hero.appendChild(left);
    wrap.appendChild(hero);
    if ((rep.blind_spots || []).length) {
      const box = el("div", { class: "banner warn" });
      box.textContent = "Telemetry Blind Spots: " + rep.blind_spots.join(" | ");
      wrap.appendChild(box);
    }
    if ((rep.clusters || []).length) {
      wrap.appendChild(el("h3", null, "Temporal Session Clusters (split on >24h gap)"));
      const ct = el("table");
      const chr = el("tr");
      for (const h of ["Cluster", "Start (UTC)", "End (UTC)", "Dwell", "Events", "Max Sev", "Tactics"]) chr.appendChild(el("th", null, h));
      ct.appendChild(el("thead")).appendChild(chr);
      const ctb = el("tbody");
      for (const cl of rep.clusters) {
        const tr = el("tr");
        tr.appendChild(el("td", { class: "mono nw" }, `C-${cl.id}`));
        tr.appendChild(el("td", { class: "mono nw" }, cl.start));
        tr.appendChild(el("td", { class: "mono nw" }, cl.end));
        tr.appendChild(el("td", { class: "mono nw" }, cl.dwell_human));
        tr.appendChild(el("td", { class: "mono nw" }, cl.event_count));
        const sTd = el("td", { class: "nw" });
        sTd.appendChild(el("span", { class: `sev sev-${cl.max_severity}` }, cl.max_severity));
        tr.appendChild(sTd);
        tr.appendChild(el("td", { class: "mono" }, cl.tactic_sequence || "-"));
        ctb.appendChild(tr);
      }
      ct.appendChild(ctb);
      wrap.appendChild(ct);
    }
  }
  wrap.appendChild(el("h3", null, `All Timeline Events (${state.timeline.length})`));
  const table = el("table");
  const hr = el("tr");
  for (const h of ["Timestamp", "Cluster", "Phase", "Severity", "Collector", "Title", "Anchor"]) hr.appendChild(el("th", null, h));
  table.appendChild(el("thead")).appendChild(hr);
  const tbody = el("tbody");
  for (const ev of state.timeline) {
    const tr = el("tr");
    tr.appendChild(el("td", { class: "mono nw" }, ev.timestamp));
    tr.appendChild(el("td", { class: "mono nw" }, ev.cluster_id ? `C-${ev.cluster_id}` : (ev.observed === false ? "undated" : ev.kind)));
    tr.appendChild(el("td", { class: "mono nw" }, ev.phase || "-"));
    const tdSev = el("td", { class: "nw" });
    tdSev.appendChild(el("span", { class: `sev sev-${ev.severity || "INFO"}` }, ev.severity || "INFO"));
    tr.appendChild(tdSev);
    tr.appendChild(el("td", { class: "mono nw" }, ev.collector || "-"));
    tr.appendChild(el("td", null, ev.title));
    tr.appendChild(el("td", { class: "mono" }, ev.anchor_ref || "-"));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function renderAttack() {
  const wrap = document.getElementById("attack-wrap");
  wrap.textContent = "";
  if (!state.attack.length) {
    wrap.appendChild(el("p", { class: "mono" }, "No MITRE ATT&CK techniques mapped yet."));
    return;
  }
  const table = el("table");
  const hr = el("tr");
  for (const h of ["Technique", "Name", "Tactic", "Hits", "Rules"]) hr.appendChild(el("th", null, h));
  table.appendChild(el("thead")).appendChild(hr);
  const tbody = el("tbody");
  for (const t of state.attack) {
    const tr = el("tr");
    tr.appendChild(el("td", { class: "mono nw" }, t.id));
    tr.appendChild(el("td", null, t.name));
    tr.appendChild(el("td", { class: "nw" }, t.tactic));
    tr.appendChild(el("td", { class: "mono nw" }, t.count));
    tr.appendChild(el("td", { class: "mono" }, (t.rules || []).join(", ")));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function renderFactsTable(snap) {
  const wrap = document.getElementById("facts-table-wrap");
  wrap.textContent = "";
  const facts = filteredFacts(snap);
  const table = el("table");
  const hr = el("tr");
  for (const h of ["Severity", "Rule", "Title", "Source", "Anchor", "SHA-256"]) hr.appendChild(el("th", null, h));
  table.appendChild(el("thead")).appendChild(hr);
  const tbody = el("tbody");
  for (const f of facts) {
    const tr = el("tr", { class: "clickable" });
    const tdSev = el("td", { class: "nw" });
    tdSev.appendChild(el("span", { class: `sev sev-${f.severity}` }, f.severity));
    tr.appendChild(tdSev);
    tr.appendChild(el("td", { class: "mono" }, f.rule_id));
    tr.appendChild(el("td", null, f.title));
    tr.appendChild(el("td", { class: "mono" }, f.source_path));
    tr.appendChild(el("td", { class: "mono" }, f.anchor_ref));
    tr.appendChild(el("td", { class: "mono nw" }, f.evidence_sha256.slice(0, 12)));
    tr.addEventListener("click", () => inspectFact(f));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function renderSkills() {
  const wrap = document.getElementById("skills-wrap");
  wrap.textContent = "";
  wrap.appendChild(el("h3", null, "Recommended Next Collectors"));
  if (!state.plan.length) {
    wrap.appendChild(el("p", { class: "mono" }, "No additional collectors recommended for current evidence inventory."));
  } else {
    const ul = el("ul");
    for (const p of state.plan) {
      ul.appendChild(el("li", { class: "mono" }, `${p.skill_id} (${p.available ? "installed" : "missing"}): ${p.reason}`));
    }
    wrap.appendChild(ul);
  }

  wrap.appendChild(el("h3", null, "Registered YAML Skills"));
  const table = el("table");
  const hr = el("tr");
  for (const h of ["ID", "Parser", "Status", "Binary", "Description"]) hr.appendChild(el("th", null, h));
  table.appendChild(el("thead")).appendChild(hr);
  const tbody = el("tbody");
  for (const sp of state.skills) {
    const tr = el("tr");
    tr.appendChild(el("td", { class: "mono nw" }, sp.id));
    tr.appendChild(el("td", { class: "mono nw" }, sp.parser));
    tr.appendChild(el("td", { class: "mono nw" }, sp.available ? "READY" : "UNAVAILABLE"));
    tr.appendChild(el("td", { class: "mono" }, sp.binary_path || sp.install_hint || "-"));
    tr.appendChild(el("td", null, sp.description));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function renderChains() {
  const wrap = document.getElementById("chains-wrap");
  if (!wrap) return;
  wrap.textContent = "";
  const rep = state.chains;
  if (!rep || !rep.chains || !rep.chains.length) {
    wrap.appendChild(el("p", { class: "mono" }, "No actionable attack chains computed yet."));
    return;
  }

  const hero = el("div", { class: "collapse-hero" });
  const left = el("div");
  left.appendChild(el("strong", null, `${rep.raw_fact_count} facts \u2192 ${rep.chain_count} chains (${rep.compression_percent}% collapsed)`));
  left.appendChild(el("div", { class: "chain-meta", style: "margin:2px 0 0 0" }, `${rep.correlated_chains} correlated multi-tool chain(s) \u00b7 max severity: ${rep.max_chain_severity}`));
  hero.appendChild(left);
  wrap.appendChild(hero);

  if (rep.choke_points && rep.choke_points.length) {
    wrap.appendChild(el("h3", null, "Choke-Point Remediation Priority"));
    const table = el("table");
    const hr = el("tr");
    for (const h of ["Observable", "Kind", "High/Crit", "Chains", "Collectors", "Action"]) hr.appendChild(el("th", null, h));
    table.appendChild(el("thead")).appendChild(hr);
    const tb = el("tbody");
    for (const cp of rep.choke_points) {
      const tr = el("tr", { class: "clickable" });
      tr.appendChild(el("td", { class: "mono" }, cp.label));
      tr.appendChild(el("td", { class: "mono nw" }, cp.kind));
      tr.appendChild(el("td", { class: "mono nw" }, `${cp.disconnected_high_crit} / ${cp.fact_count}`));
      tr.appendChild(el("td", { class: "mono nw" }, cp.chain_count));
      tr.appendChild(el("td", { class: "mono" }, (cp.collectors || []).join(", ")));
      tr.appendChild(el("td", null, cp.action));
      tr.addEventListener("click", () => {
        inspect(`Choke Point (${cp.kind})`, [
          ["Key", cp.key],
          ["Disconnects", `${cp.disconnected_high_crit} high/crit fact(s)`],
          ["Collectors", (cp.collectors || []).join(", ")],
          ["Remediation", cp.action],
        ]);
        runTrace(`${cp.kind}:${cp.key}`);
      });
      tb.appendChild(tr);
    }
    table.appendChild(tb);
    wrap.appendChild(table);
  }

  wrap.appendChild(el("h3", null, `Ranked Attack Chains (${rep.chains.length})`));
  for (const ch of rep.chains) {
    const card = el("div", { class: ch.correlated ? "chain-card correlated" : "chain-card" });
    const head = el("div", { class: "chain-head" });
    const title = el("div", { class: "chain-title" });
    title.appendChild(el("span", { class: `sev sev-${ch.severity}` }, ch.severity));
    title.appendChild(document.createTextNode(` ${ch.id} \u2014 ${ch.title}`));
    if (ch.correlated) title.appendChild(el("span", { class: "pill" }, "CORRELATED"));
    head.appendChild(title);
    head.appendChild(el("span", { class: "mono" }, `score=${ch.score}`));
    card.appendChild(head);
    const techs = (ch.techniques || []).map((t) => t.id).join(", ");
    card.appendChild(el("div", { class: "chain-meta" }, `${ch.summary} \u00b7 collectors=[${(ch.collectors || []).join(", ")}]${techs ? " \u00b7 ATT&CK=[" + techs + "]" : ""}${ch.score_breakdown ? " \u00b7 " + ch.score_breakdown : ""}`));

    const steps = ch.path_steps || [];
    if (steps.length) {
      const sw = el("div", { class: "chain-svg-wrap" });
      const width = Math.max(200, 12 + steps.length * 164);
      const svg = svgEl("svg", { width, height: 68, viewBox: `0 0 ${width} 68` });
      steps.forEach((st, i) => {
        const ci = st.indexOf(":");
        const kind = ci > 0 ? st.slice(0, ci) : "node";
        let lbl = ci > 0 ? st.slice(ci + 1) : st;
        const fullLbl = lbl;
        if (lbl.includes("/") && (kind === "file" || kind === "workflow" || kind === "electron_app")) {
          const parts = lbl.split("/");
          if (parts[parts.length - 1]) lbl = parts[parts.length - 1];
        }
        const x = 6 + i * 164;
        if (i > 0) {
          svg.appendChild(svgEl("line", { x1: x - 18, y1: 34, x2: x - 1, y2: 34, stroke: "#5fa8d3", "stroke-width": 1.6 }));
          svg.appendChild(svgEl("path", { d: `M ${x - 1} 34 l -5 -3.5 l 0 7 z`, fill: "#5fa8d3" }));
        }
        const g = svgEl("g", { class: "graph-node" });
        g.appendChild(svgEl("rect", { x, y: 12, width: 146, height: 44 }));
        g.appendChild(svgEl("rect", { x, y: 12, width: 4, height: 44, fill: KIND_COLORS[kind] || "#94a3b8", stroke: "none" }));
        g.appendChild(svgEl("text", { x: x + 10, y: 29, class: "graph-sub" }, kind));
        g.appendChild(svgEl("text", { x: x + 10, y: 45, class: "graph-label" }, clip(lbl, 19)));
        g.addEventListener("click", () => {
          inspect(`${ch.id} (${kind})`, [
            ["Step", st],
            ["Chain Score", ch.score],
            ["Facts", (ch.facts || []).map((f) => `[${f.severity}] ${f.rule_id}`).join("\n")],
          ]);
          runTrace(`${kind}:${fullLbl}`);
        });
        svg.appendChild(g);
      });
      sw.appendChild(svg);
      card.appendChild(sw);
    }
    wrap.appendChild(card);
  }
}

function renderAll() {
  if (!state.snap) return;
  renderMetrics(state.snap);
  renderChains();
  renderInvestigationGraph(state.snap);
  renderEntityGraph(state.snap);
  renderCorrelations();
  renderTimeline();
  renderAttack();
  renderFactsTable(state.snap);
  renderSkills();
}

async function boot() {
  const [snapRes, skillsRes, planRes, corrRes, chainsRes, tlRes, attRes] = await Promise.all([
    fetch("/api/snapshot"),
    fetch("/api/skills"),
    fetch("/api/plan"),
    fetch("/api/correlations"),
    fetch("/api/chains"),
    fetch("/api/timeline"),
    fetch("/api/attack"),
  ]);
  state.snap = await snapRes.json();
  state.nodeById = new Map((state.snap.nodes || []).map((n) => [n.id, n]));
  state.skills = await skillsRes.json();
  state.plan = (await planRes.json()).recommendations || [];
  state.correlations = (await corrRes.json()).correlations || [];
  state.chains = await chainsRes.json();
  const tlBody = await tlRes.json();
  state.timelineReport = tlBody;
  state.timeline = tlBody.events || [];
  state.attack = (await attRes.json()).techniques || [];

  const kindSel = document.getElementById("filter-kind");
  for (const k of Object.keys(state.snap.summary.nodes_by_kind || {}).sort()) {
    kindSel.appendChild(el("option", { value: k }, k));
  }
  renderAll();
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    btn.classList.add("active");
    const target = btn.getAttribute("data-view");
    state.view = target;
    document.getElementById("view-" + target).classList.add("active");
  });
});

document.getElementById("filter-search").addEventListener("input", renderAll);
document.getElementById("filter-sev").addEventListener("change", renderAll);
document.getElementById("filter-kind").addEventListener("change", renderAll);
document.getElementById("btn-verify").addEventListener("click", async () => {
  const res = await fetch("/api/verify");
  const data = await res.json();
  const banner = document.getElementById("verify-banner");
  banner.classList.remove("hidden", "ok", "warn");
  if (data.modified === 0 && data.missing === 0) {
    banner.classList.add("ok");
    banner.textContent = `Chain of custody verified: ${data.ok} OK, 0 modified, 0 missing.`;
  } else {
    banner.classList.add("warn");
    banner.textContent = `Integrity mismatch: ${data.ok} OK, ${data.modified} modified, ${data.missing} missing.`;
  }
});

async function runTrace(entityKey) {
  try {
    const res = await fetch(`/api/trace?entity=${encodeURIComponent(entityKey)}&depth=2`);
    const data = await res.json();
    state.highlightNodeIds = new Set((data.nodes || []).map((hn) => hn.node.id));
    renderEntityGraph(state.snap);
    const body = document.getElementById("inspector-body");
    const box = el("div", { class: "trace-box" });
    box.appendChild(el("div", { class: "kv-k" }, `Subgraph (${(data.nodes || []).length} nodes, ${(data.facts || []).length} facts)`));
    const list = (data.nodes || []).slice(0, 14).map((hn) => `[hop ${hn.hop}] ${hn.node.kind}:${hn.node.label}`).join("\n");
    box.appendChild(el("pre", { class: "trace-pre" }, list || "No reachable nodes."));
    const hq = data.hunt_queries || {};
    const queries = [...(hq.spl || []).map((q) => "SPL: " + q), ...(hq.kql || []).map((q) => "KQL: " + q), ...(hq.zeek || []).map((q) => "ZEEK: " + q)];
    if (queries.length) {
      box.appendChild(el("div", { class: "kv-k" }, "Hunt Queries"));
      box.appendChild(el("pre", { class: "trace-pre" }, queries.join("\n")));
    }
    const old = body.querySelector(".trace-box");
    if (old) old.remove();
    body.appendChild(box);
  } catch (err) {
    console.error("trace failed", err);
  }
}

const panState = new Map();
function attachPanZoom(svgId) {
  const svg = document.getElementById(svgId);
  if (!svg) return;
  const st = { tx: 0, ty: 0, scale: 1, dragging: false, lx: 0, ly: 0 };
  panState.set(svgId, st);
  const apply = () => {
    const vb = (svg.getAttribute("viewBox") || "0 0 1120 620").split(/\s+/).map(Number);
    if (vb.length !== 4) return;
    svg.style.transformOrigin = "0 0";
    svg.style.transform = `translate(${st.tx}px, ${st.ty}px) scale(${st.scale})`;
  };
  svg.addEventListener("wheel", (e) => {
    if (!e.ctrlKey && !e.metaKey && Math.abs(e.deltaY) < 4) return;
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    st.scale = Math.min(4, Math.max(0.4, st.scale * factor));
    apply();
  }, { passive: false });
  svg.addEventListener("mousedown", (e) => {
    if (e.target.closest(".graph-node")) return;
    st.dragging = true;
    st.lx = e.clientX;
    st.ly = e.clientY;
  });
  window.addEventListener("mousemove", (e) => {
    if (!st.dragging) return;
    st.tx += e.clientX - st.lx;
    st.ty += e.clientY - st.ly;
    st.lx = e.clientX;
    st.ly = e.clientY;
    apply();
  });
  window.addEventListener("mouseup", () => { st.dragging = false; });
}

attachPanZoom("svg-investigation");
attachPanZoom("svg-entities");
document.getElementById("btn-reset-zoom").addEventListener("click", () => {
  for (const [id, st] of panState.entries()) {
    st.tx = 0; st.ty = 0; st.scale = 1;
    const svg = document.getElementById(id);
    if (svg) svg.style.transform = "";
  }
  document.getElementById("filter-search").value = "";
  document.getElementById("filter-sev").value = "ALL";
  document.getElementById("filter-kind").value = "ALL";
  state.highlightNodeIds = new Set();
  if (state.snap) renderAll();
});

boot().catch((err) => {
  document.getElementById("case-title").textContent = "failed to load case: " + err.message;
});
