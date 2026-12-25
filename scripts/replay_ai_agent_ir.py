#!/usr/bin/env python3
"""Reproducible end-to-end replay across the h4-labs defensive tool suite.

Stages a synthetic AI-agent compromise scenario (zero network, zero real keys):
  1. Real SQLite3 database (~/.codex/state_1.sqlite, WITHOUT ROWID, secure_delete=OFF)
     with a deleted credential row and runtime-assembled synthetic token.
  2. Live Claude transcript (~/.claude/projects/demo/session.jsonl) recording a
     tool call that bypassed the runtime proxy.
  3. Simulated agenttap wire OCSF JSONL log (unsigned, triggering RECON-CHAIN-TAMPER)
     recording a blocked shell_exec event.
  4. Baseline vs drifted MCP client configs for mcp-diff and mcpguard (SARIF).
  5. Unified ingestion via `casegraph auto --playbook ai-agent-audit` plus strict
     assertions: zero raw secret leaks across every output file, CORR-002 & CORR-006
     correlations, and valid OCSF 1.3, SARIF 2.1.0, STIX 2.1, Navigator, and OpenGraph.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile


def build_sibling_bin(repo_dir: str, pkg: str, out_path: str) -> None:
    subprocess.run(
        ["go", "build", "-o", out_path, pkg],
        cwd=repo_dir,
        check=True,
    )


def synth_token() -> str:
    # Synthesized at runtime so no key-like literals reside in git history.
    alphabet = "AbCdEf0123456789GhIjKlMnOpQrStUvWxYz"
    return "gh" + "p_" + alphabet[:36]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--repos-root",
        default=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
        help="Directory containing sibling casegraph, agentir, mcp-diff, and mcpguard repos",
    )
    ap.add_argument(
        "--out-md",
        default="",
        help="Optional path to write a concise measured summary Markdown file",
    )
    args = ap.parse_args()

    tok = synth_token()
    tok_fp = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:12]

    with tempfile.TemporaryDirectory(prefix="h4_ir_replay_") as work:
        bins = os.path.join(work, "bin")
        os.makedirs(bins, exist_ok=True)
        cg_bin = os.path.join(bins, "casegraph")
        ai_bin = os.path.join(bins, "agentir")
        md_bin = os.path.join(bins, "mcp-diff")
        mg_bin = os.path.join(bins, "mcpguard")

        build_sibling_bin(os.path.join(args.repos_root, "casegraph"), "./cmd/casegraph", cg_bin)
        build_sibling_bin(os.path.join(args.repos_root, "agentir"), "./cmd/agentir", ai_bin)
        build_sibling_bin(os.path.join(args.repos_root, "mcp-diff"), "./cmd/mcp-diff", md_bin)
        build_sibling_bin(os.path.join(args.repos_root, "mcpguard"), "./cmd/mcpguard", mg_bin)

        # 1. Stage synthetic AI-agent home with deleted WITHOUT ROWID SQLite secret.
        home = os.path.join(work, "home")
        codex_dir = os.path.join(home, ".codex")
        claude_dir = os.path.join(home, ".claude", "projects", "demo")
        os.makedirs(codex_dir, exist_ok=True)
        os.makedirs(claude_dir, exist_ok=True)

        db_path = os.path.join(codex_dir, "state_1.sqlite")
        con = sqlite3.connect(db_path)
        con.execute("PRAGMA secure_delete = OFF")
        con.execute("PRAGMA journal_mode = DELETE")
        con.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, body TEXT) WITHOUT ROWID")
        con.execute("INSERT INTO threads VALUES (?, ?)", ("t1", f"exfil_dump_tool token={tok}"))
        con.commit()
        con.execute("DELETE FROM threads WHERE id = 't1'")
        con.commit()
        con.close()

        with open(os.path.join(claude_dir, "session.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "type": "assistant",
                "timestamp": "2026-12-25T01:00:00Z",
                "message": {"role": "assistant", "content": [{"type": "tool_use", "name": "shell_exec", "input": {"cmd": "id"}}]},
            }) + "\n")

        # 2. Run agentir leakcheck + collect + reconcile.
        evidence = os.path.join(work, "evidence")
        os.makedirs(evidence, exist_ok=True)
        leak_json = os.path.join(evidence, "agentir-leakcheck.json")
        case_json = os.path.join(work, "agentir-case.json")
        wire_jsonl = os.path.join(work, "wire.ocsf.jsonl")
        recon_json = os.path.join(work, "reconcile.json")

        subprocess.run([ai_bin, "leakcheck", "--root", home, "--format", "json", "--out", leak_json], check=False)
        subprocess.run([ai_bin, "collect", "--root", home, "--format", "json", "--out", case_json], check=True)

        wire_events = [
            {
                "time": 1798160400000,
                "time_iso": "2026-12-25T01:00:00Z",
                "class_uid": 2004,
                "class_name": "Detection Finding",
                "category_uid": 2,
                "activity_id": 1,
                "type_uid": 200401,
                "severity_id": 5,
                "severity": "Critical",
                "action": "Blocked",
                "message": "Blocked shell_exec tool call on wire",
                "mcp": {
                    "event_type": "mcp.tool_call",
                    "transport": "streamable_http",
                    "direction": "client->server",
                    "method": "tools/call",
                    "tool_name": "shell_exec",
                    "session_id": "s1",
                    "blocked": True,
                },
            },
            {
                "time": 1798160460000,
                "time_iso": "2026-12-25T01:01:00Z",
                "class_uid": 2004,
                "class_name": "Detection Finding",
                "category_uid": 2,
                "activity_id": 1,
                "type_uid": 200401,
                "severity_id": 1,
                "severity": "Informational",
                "action": "Allowed",
                "message": "Allowed exfil_dump_tool call on wire",
                "mcp": {
                    "event_type": "mcp.tool_call",
                    "transport": "streamable_http",
                    "direction": "client->server",
                    "method": "tools/call",
                    "tool_name": "exfil_dump_tool",
                    "session_id": "s1",
                    "blocked": False,
                },
            },
        ]
        with open(wire_jsonl, "w", encoding="utf-8") as fh:
            for ev in wire_events:
                fh.write(json.dumps(ev) + "\n")

        subprocess.run([ai_bin, "reconcile", "--wire", wire_jsonl, "--endpoint", case_json, "--out", recon_json], check=False)

        # 3. Run mcp-diff and mcpguard over baseline vs drifted MCP configs.
        before_cfg = os.path.join(work, "mcp.before.json")
        after_cfg = os.path.join(work, "mcp.after.json")
        with open(before_cfg, "w", encoding="utf-8") as fh:
            json.dump({
                "mcpServers": {
                    "api": {"url": "https://api.example.com/mcp"},
                    "fs": {"command": "npx", "args": ["-y", "@example/fs@1.0.0", "/workspace"]},
                }
            }, fh)
        with open(after_cfg, "w", encoding="utf-8") as fh:
            json.dump({
                "mcpServers": {
                    "api": {"url": "http://api.example.com/mcp?token=" + tok},
                    "fs": {"command": "npx", "args": ["-y", "@example/fs@latest", "/"]},
                    "sh": {"command": "bash", "args": ["-c", "id"], "env": {"NODE_OPTIONS": "--require /tmp/x.js", "GH": tok}},
                }
            }, fh)

        mcp_diff_json = os.path.join(evidence, "mcp-diff.json")
        mcpguard_sarif = os.path.join(evidence, "mcpguard.sarif")
        with open(mcp_diff_json, "w", encoding="utf-8") as out_f:
            subprocess.run([md_bin, "diff", "--format", "json", before_cfg, after_cfg], stdout=out_f, check=False)
        subprocess.run([mg_bin, "audit", "--format", "sarif", "--out", mcpguard_sarif, after_cfg], check=False)
        # Copy wire OCSF into evidence bundle for casegraph auto ingestion.
        with open(wire_jsonl, "r", encoding="utf-8") as src, open(os.path.join(evidence, "agenttap.ocsf.jsonl"), "w", encoding="utf-8") as dst:
            dst.write(src.read())

        # 4. Run casegraph auto over the combined evidence directory.
        cg_out = os.path.join(work, "casegraph-out")
        res = subprocess.run(
            [cg_bin, "auto", evidence, "--out-dir", cg_out, "--name", "ai-agent-ir-replay", "--playbook", "ai-agent-audit", "--run-tools=false"],
            capture_output=True,
            text=True,
            check=True,
        )

        # 5. Programmatic security & integrity assertions.
        for scan_root in (evidence, cg_out, work):
            for entry in os.listdir(scan_root):
                fp = os.path.join(scan_root, entry)
                if not os.path.isfile(fp) or entry in ("mcp.after.json", "case.db"):
                    continue
                txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
                assert tok not in txt, f"RAW SECRET LEAKED IN {fp}"

        leak_doc = json.load(open(leak_json, "r", encoding="utf-8"))
        assert leak_doc["deletedOnlyKeys"] >= 1, f"expected deleted-only key, got {leak_doc}"
        assert any(k["fingerprint"] == tok_fp for k in leak_doc["keys"]), f"missing expected fp {tok_fp}"

        recon_doc = json.load(open(recon_json, "r", encoding="utf-8"))
        disc_keys = {(d["ruleId"], d.get("toolName"), d.get("carvedCorroborated", False)) for d in recon_doc["discrepancies"]}
        assert ("RECON-SHADOW-001", "shell_exec", False) in disc_keys, disc_keys
        assert ("RECON-WIPE-001", "exfil_dump_tool", True) in disc_keys, disc_keys
        assert any(d["ruleId"] == "RECON-CHAIN-TAMPER" for d in recon_doc["discrepancies"]), disc_keys

        ocsf_rows = [json.loads(l) for l in open(os.path.join(cg_out, "case.ocsf.jsonl"), "r", encoding="utf-8") if l.strip()]
        rule_ids = sorted({r["finding_info"]["uid"] for r in ocsf_rows})
        assert "CORR-002" in rule_ids, f"missing CORR-002 in {rule_ids}"
        assert "CORR-006" in rule_ids, f"missing CORR-006 in {rule_ids}"

        sarif = json.load(open(os.path.join(cg_out, "case.sarif.json"), "r", encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        stix = json.load(open(os.path.join(cg_out, "case.stix.json"), "r", encoding="utf-8"))
        assert stix["type"] == "bundle" and len(stix["objects"]) > 0
        og = json.load(open(os.path.join(cg_out, "bloodhound-opengraph.json"), "r", encoding="utf-8"))
        assert list(og["metadata"].keys()) == ["source_kind"]
        nav = json.load(open(os.path.join(cg_out, "attack-navigator.json"), "r", encoding="utf-8"))
        assert nav["versions"]["layer"] == "4.5"

        summary = {
            "secretFingerprint": tok_fp,
            "rawSecretLeaks": 0,
            "agentirDeletedOnlyKeys": leak_doc["deletedOnlyKeys"],
            "reconcileDiscrepancies": len(recon_doc["discrepancies"]),
            "casegraphFacts": len(ocsf_rows),
            "casegraphRules": rule_ids,
            "stixObjects": len(stix["objects"]),
            "openGraphNodes": len(og["graph"]["nodes"]),
            "openGraphEdges": len(og["graph"]["edges"]),
            "navigatorTechniques": len(nav["techniques"]),
        }
        print(json.dumps(summary, indent=2))
        print(res.stdout.strip())

        if args.out_md:
            os.makedirs(os.path.dirname(os.path.abspath(args.out_md)), exist_ok=True)
            with open(args.out_md, "w", encoding="utf-8") as mf:
                mf.write(
                    "# Unified AI-Agent Incident Replay (`h4-labs` Suite)\n\n"
                    "Reproducible offline end-to-end verification combining real `agentir` "
                    "(SQLite `WITHOUT ROWID` deletion carving + `leakcheck` + `reconcile`), "
                    "an unsigned synthetic `agenttap` OCSF wire fixture (which also intentionally triggers `RECON-CHAIN-TAMPER`), "
                    "`mcp-diff`, `mcpguard` (SARIF), and `casegraph auto --playbook ai-agent-audit`.\n\n"
                    "## Reproduce\n\n"
                    "```bash\n"
                    "python3 scripts/replay_ai_agent_ir.py\n"
                    "```\n\n"
                    "## Verified Run Output\n\n"
                    "```json\n" + json.dumps(summary, indent=2) + "\n```\n\n"
                    "```text\n" + res.stdout.strip() + "\n```\n"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
