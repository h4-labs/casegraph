"use strict";

// Client-side fetch adapter enabling the exact embedded casegraph web console
// to run as a zero-backend static demo on GitHub Pages (./data/*.json).
(function () {
  const realFetch = window.fetch.bind(window);
  let cachePromise = null;

  function loadBundle() {
    if (!cachePromise) {
      cachePromise = realFetch("./demo-data.json").then((r) => {
        if (!r.ok) throw new Error("demo-data.json HTTP " + r.status);
        return r.json();
      });
    }
    return cachePromise;
  }

  function jsonRes(obj, status) {
    return new Response(JSON.stringify(obj), {
      status: status || 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  }

  function quoteSlice(items) {
    return items.map((s) => '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"');
  }

  function buildTrace(snap, query, maxDepth) {
    const depth = Math.max(0, Math.min(6, Number.isFinite(maxDepth) ? maxDepth : 2));
    const q = String(query || "").trim().toLowerCase();
    const nodes = snap.nodes || [];
    const edges = snap.edges || [];
    const facts = snap.facts || [];
    const nodeById = new Map(nodes.map((n) => [n.id, n]));

    const seeds = [];
    const dist = new Map();
    const queue = [];
    for (const n of nodes) {
      const full = (n.kind + ":" + n.key).toLowerCase();
      const fullLabel = (n.kind + ":" + n.label).toLowerCase();
      if (!q || full === q || fullLabel === q || full.includes(q) || String(n.label).toLowerCase().includes(q)) {
        seeds.push(n);
        dist.set(n.id, 0);
        queue.push(n.id);
      }
    }

    const adj = new Map();
    const connect = (a, b) => {
      if (a === b) return;
      if (!adj.has(a)) adj.set(a, new Set());
      if (!adj.has(b)) adj.set(b, new Set());
      adj.get(a).add(b);
      adj.get(b).add(a);
    };
    for (const e of edges) connect(e.src_node_id, e.dst_node_id);
    for (const f of facts) {
      const ids = f.linked_node_ids || [];
      for (let i = 0; i < ids.length; i++) {
        for (let j = i + 1; j < ids.length; j++) connect(ids[i], ids[j]);
      }
    }

    for (let head = 0; head < queue.length; head++) {
      const cur = queue[head];
      const d = dist.get(cur);
      if (d >= depth) continue;
      for (const nb of adj.get(cur) || []) {
        if (!dist.has(nb)) {
          dist.set(nb, d + 1);
          queue.push(nb);
        }
      }
    }

    const hopNodes = [];
    for (const [nid, hop] of dist.entries()) {
      const n = nodeById.get(nid);
      if (n) hopNodes.push({ node: n, hop });
    }
    hopNodes.sort((a, b) => a.hop - b.hop || a.node.kind.localeCompare(b.node.kind) || a.node.key.localeCompare(b.node.key));

    const subFacts = facts.filter((f) => (f.linked_node_ids || []).some((nid) => dist.has(nid)));
    const hashes = [], domains = [], ips = [];
    const seen = new Set();
    for (const hn of hopNodes) {
      const v = String(hn.node.key || "").trim();
      if (!v || seen.has(v)) continue;
      if (hn.node.kind === "hash" && v.length === 64) { seen.add(v); hashes.push(v.toLowerCase()); }
      else if (hn.node.kind === "domain") { seen.add(v); domains.push(v.toLowerCase()); }
      else if (hn.node.kind === "ip") { seen.add(v); ips.push(v); }
    }
    const spl = [], kql = [], zeek = [];
    if (hashes.length) {
      const qh = quoteSlice(hashes);
      spl.push(`index=* (${qh.map((x) => "sha256=" + x).join(" OR ")})`);
      kql.push(`DeviceProcessEvents | where SHA256 in~ (${qh.join(", ")})`);
      zeek.push(`jq 'select(.sha256 == ${qh.join(" or .sha256 == ")})' files.log`);
    }
    if (domains.length) {
      const qd = quoteSlice(domains);
      spl.push(`index=* (${qd.map((x) => "query=" + x).join(" OR ")})`);
      kql.push(`DnsEvents | where Name in~ (${qd.join(", ")})`);
      zeek.push(`jq 'select(.query == ${qd.join(" or .query == ")})' dns.log`);
    }
    if (ips.length) {
      const qi = quoteSlice(ips);
      spl.push(`index=* (${qi.map((x) => "dest_ip=" + x).join(" OR ")})`);
      kql.push(`DeviceNetworkEvents | where RemoteIP in (${qi.join(", ")})`);
      zeek.push(`jq 'select(."id.resp_h" == ${qi.join(' or ."id.resp_h" == ')})' conn.log`);
    }
    return { seeds, depth, nodes: hopNodes, facts: subFacts, hunt_queries: { spl, kql, zeek } };
  }

  window.fetch = async function (input, init) {
    const rawUrl = typeof input === "string" ? input : input.url;
    if (!rawUrl.startsWith("/api/")) return realFetch(input, init);
    const url = new URL(rawUrl, window.location.origin);
    const p = url.pathname;
    const bundle = await loadBundle();
    if (p === "/api/snapshot") return jsonRes(bundle.snapshot);
    if (p === "/api/chains") return jsonRes(bundle.chains);
    if (p === "/api/correlations") return jsonRes({ correlations: bundle.correlations || [] });
    if (p === "/api/timeline") {
      if (bundle.timeline_report) return jsonRes(bundle.timeline_report);
      return jsonRes({ events: bundle.timeline || [] });
    }
    if (p === "/api/attack") return jsonRes({ techniques: bundle.attack || [] });
    if (p === "/api/skills") return jsonRes(bundle.skills || []);
    if (p === "/api/plan") return jsonRes({ recommendations: bundle.plan || [] });
    if (p === "/api/verify") {
      const ok = (bundle.snapshot.evidence_files || []).length;
      return jsonRes({ ok, modified: 0, missing: 0, results: [] });
    }
    if (p === "/api/trace") {
      return jsonRes(buildTrace(bundle.snapshot, url.searchParams.get("entity"), parseInt(url.searchParams.get("depth") || "2", 10)));
    }
    return jsonRes({ error: "not available in static demo" }, 404);
  };
})();
