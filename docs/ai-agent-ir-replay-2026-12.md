# Unified AI-Agent Incident Replay (`h4-labs` Suite)

Reproducible offline end-to-end verification combining real `agentir` (SQLite `WITHOUT ROWID` deletion carving + `leakcheck` + `reconcile`), an unsigned synthetic `agenttap` OCSF wire fixture (which also intentionally triggers `RECON-CHAIN-TAMPER`), `mcp-diff`, `mcpguard` (SARIF), and `casegraph auto --playbook ai-agent-audit`.

## Reproduce

```bash
python3 scripts/replay_ai_agent_ir.py
```

## Verified Run Output

```json
{
  "secretFingerprint": "1102425073b9",
  "rawSecretLeaks": 0,
  "agentirDeletedOnlyKeys": 1,
  "reconcileDiscrepancies": 3,
  "casegraphFacts": 9,
  "casegraphRules": [
    "AGENTIR-GITHUB_PAT",
    "CORR-002",
    "CORR-006",
    "MCP-DIFF-002",
    "MCP-DIFF-006",
    "MCP-DIFF-008",
    "SARIF-MCPGUARD-MCPG-003",
    "SARIF-MCPGUARD-MCPG-004"
  ],
  "stixObjects": 48,
  "openGraphNodes": 23,
  "openGraphEdges": 24,
  "navigatorTechniques": 4
}
```

```text
Playbook: ai-agent-audit (AI Coding Agent & MCP Audit)
[INVENTORY  ] files=4
[AUTO-IMPORT] agentir-leakcheck (agentir-leakcheck.json) nodes=3 edges=2 facts=1
[AUTO-IMPORT] ocsf-jsonl       (agenttap.ocsf.jsonl) nodes=2 edges=0 facts=0
[AUTO-IMPORT] mcp-diff         (mcp-diff.json) nodes=2 edges=0 facts=4
[AUTO-IMPORT] sarif            (mcpguard.sarif) nodes=3 edges=0 facts=2
[FINDINGS   ] correlate            matched=2 new=2 (rules=14)

VERDICT: 9 raw fact(s) -> 3 attack chain(s) (62% collapsed | 2 correlated | max=CRITICAL)
  CHAIN-01 [CRITICAL] [CORR  ] score=87  CRITICAL chain (secret_fp:1102425073b9)
           why : facts=62 + multi_collector=0 + corr=25 (CORR-002,CORR-006)
           path: file:/tmp/h4_ir_replay_9fuo2ioz/home/.codex/state_1.sqlite -> secret_fp:1102425073b9 -> agent_session:codex:state_1.sqlite
  CHAIN-02 [HIGH    ] [CORR  ] score=86  HIGH chain (domain:api.example.com)
           why : facts=76 + multi_collector=0 + corr=10 (CORR-006)
           path: domain:api.example.com -> agent_session:mcp:mcp.after.json
  CHAIN-03 [HIGH    ] [single] score=44  UnsafeExecutionOrUnpinnedPackage
           why : facts=44 + multi_collector=0 + corr=0
           path: file:mcp.after.json

Top Choke-Point Remediations:
  #1 mcp:mcp.after.json         (agent_session) disconnects 3/5 high-crit facts | bridge=1 | [mcp-diff] -> Review linked evidence anchors and isolate affected resource.
  #2 /tmp/h4_ir_replay_9fuo2ioz/home/.codex/state_1.sqlite (file) disconnects 2/3 high-crit facts | bridge=2 | [agentir-leakcheck] -> Remediate vulnerability and rotate any secret referencing this file.
  #3 1102425073b9               (secret_fp) disconnects 2/3 high-crit facts | bridge=2 | [agentir-leakcheck] -> Rotate and revoke credential; purge history & VACUUM agent SQLite stores.
  #4 codex:state_1.sqlite       (agent_session) disconnects 2/3 high-crit facts | bridge=2 | [agentir-leakcheck] -> Review linked evidence anchors and isolate affected resource.
  #5 mcp.after.json             (file) disconnects 2/2 high-crit facts | bridge=0 | [sarif] -> Remediate vulnerability and rotate any secret referencing this file.

Bundle written to /tmp/h4_ir_replay_9fuo2ioz/casegraph-out (report.html, bloodhound-opengraph.json, attack-navigator.json, case.stix.json, detected-sigma.yml, case.ocsf.jsonl, case.sarif.json, case.dot, casegraph-report.md, summary.json, case.db)
```
