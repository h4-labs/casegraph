#!/usr/bin/env python3
"""Measure honest per-temporal-cluster chain collapse vs cross-time over-merging.

Reads a casegraph SQLite case.db (read-only) produced over a multi-sample corpus
such as EVTX-ATTACK-SAMPLES and reports:
  - Global raw fact count vs chain count (naive collapse ratio)
  - Number of chains that merge facts spanning disjoint temporal clusters (>24h gap)
  - Per-cluster fact counts, rule diversity, host count, and within-cluster collapse
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import sqlite3


def parse_ts(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    raw = s.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        d = dt.datetime.fromisoformat(raw)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True, help="Path to casegraph case.db")
    ap.add_argument("--summary", required=True, help="Path to casegraph summary.json")
    ap.add_argument("--gap-hours", type=float, default=6.0, help="Gap threshold separating temporal clusters")
    ap.add_argument("--json-out", help="Optional JSON output path")
    args = ap.parse_args()

    summary = json.load(open(args.summary, "r", encoding="utf-8"))
    con = sqlite3.connect(f"file:{os.path.abspath(args.db)}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    facts = [dict(r) for r in con.execute("SELECT id, rule_id, severity, source_path, anchor_ref, observed_at FROM facts ORDER BY id")]
    con.close()

    # Map fact ID -> chain ID from summary.json (`chains[].facts[].id`)
    fact_to_chain: dict[int, str] = {}
    chains = (summary.get("chains") or {}).get("chains") or []
    for ch in chains:
        cid = ch.get("id", "?")
        for fo in ch.get("facts") or []:
            if isinstance(fo, dict) and "id" in fo:
                fact_to_chain[int(fo["id"])] = cid
            elif isinstance(fo, int):
                fact_to_chain[fo] = cid
        for fid in ch.get("fact_ids") or []:
            fact_to_chain[int(fid)] = cid

    dated = []
    undated = 0
    for f in facts:
        ts = parse_ts(f.get("observed_at"))
        if ts is None:
            undated += 1
        else:
            dated.append((ts, f))
    dated.sort(key=lambda x: x[0])

    clusters: list[list[tuple[dt.datetime, dict]]] = []
    gap_td = dt.timedelta(hours=args.gap_hours)
    for ts, f in dated:
        if not clusters or (ts - clusters[-1][-1][0]) > gap_td:
            clusters.append([(ts, f)])
        else:
            clusters[-1].append((ts, f))

    chain_clusters: dict[str, set[int]] = collections.defaultdict(set)
    cluster_rows = []
    for idx, cl in enumerate(clusters, start=1):
        start_ts = cl[0][0]
        end_ts = cl[-1][0]
        span_s = max(0, int((end_ts - start_ts).total_seconds()))
        srcs = {f["source_path"] for _, f in cl}
        rules = {f["rule_id"] for _, f in cl}
        cids = sorted({fact_to_chain.get(f["id"], "unassigned") for _, f in cl})
        for c in cids:
            chain_clusters[c].add(idx)
        cluster_rows.append({
            "cluster": f"C-{idx}",
            "start_utc": start_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end_utc": end_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "span_seconds": span_s,
            "fact_count": len(cl),
            "unique_rules": len(rules),
            "unique_sources": len(srcs),
            "chain_ids": cids,
            "within_cluster_collapse_pct": round(100.0 * (1.0 - (len(cids) / len(cl))), 1) if cl else 0.0,
        })

    overmerged = [
        {"chain_id": cid, "cluster_count": len(cls), "clusters": sorted(cls)}
        for cid, cls in sorted(chain_clusters.items())
        if cid != "unassigned" and len(cls) > 1
    ]

    naive_raw = (summary.get("chains") or {}).get("raw_fact_count", len(facts))
    naive_chains = (summary.get("chains") or {}).get("chain_count", len(chains))
    naive_pct = (summary.get("chains") or {}).get("compression_percent", 0)

    # Honest cluster-scoped total: count each (cluster, chain) pair + 1 if undated facts exist in unclustered chains.
    effective_incidents = sum(len(r["chain_ids"]) for r in cluster_rows)
    honest_dated_pct = round(100.0 * (1.0 - (effective_incidents / len(dated))), 1) if dated else 0.0

    report = {
        "gap_hours": args.gap_hours,
        "total_facts": len(facts),
        "dated_facts": len(dated),
        "undated_facts": undated,
        "naive_raw_fact_count": naive_raw,
        "naive_chain_count": naive_chains,
        "naive_collapse_percent": naive_pct,
        "temporal_clusters": len(cluster_rows),
        "effective_cluster_chain_pairs": effective_incidents,
        "honest_dated_collapse_percent": honest_dated_pct,
        "overmerged_chains_spanning_multiple_clusters": overmerged,
        "clusters": cluster_rows,
    }

    print(
        f"facts={len(facts)} (dated={len(dated)}, undated={undated}) | "
        f"naive={naive_raw}->{naive_chains} ({naive_pct}%) | "
        f"clusters={len(cluster_rows)} (gap>{args.gap_hours:g}h) | "
        f"cluster_chain_pairs={effective_incidents} (dated_collapse={honest_dated_pct}%) | "
        f"overmerged_chains={len(overmerged)}"
    )
    print()
    print("| Cluster | Start (UTC) | Span (s) | Facts | Rules | Sources | Chain IDs | Within-Cluster Collapse |")
    print("|---|---|---:|---:|---:|---:|---|---:|")
    for r in cluster_rows:
        print(
            f"| `{r['cluster']}` | `{r['start_utc']}` | {r['span_seconds']} | {r['fact_count']} | "
            f"{r['unique_rules']} | {r['unique_sources']} | `{','.join(r['chain_ids'])}` | {r['within_cluster_collapse_pct']:.1f}% |"
        )
    if overmerged:
        print("\nOver-merged chains spanning disjoint temporal clusters:")
        for om in overmerged:
            print(f"- `{om['chain_id']}` merges {om['cluster_count']} disjoint clusters: {om['clusters']}")

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
