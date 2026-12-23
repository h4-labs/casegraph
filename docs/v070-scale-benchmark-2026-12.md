# `casegraph v0.7.0` Scale, Fleet & Multi-Domain Benchmark (December 2026)

Three reproducible measurements verifying `casegraph v0.7.0` across real public Windows EVTX captures, all six `h4-labs` repositories, and a 13-tool multi-domain archive (host, network, cloud, active scan, SAST, secret, CI, SBOM, and SCA).

## 1. Full Public `EVTX-ATTACK-SAMPLES` Corpus

```bash
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa \
  casegraph auto /path/to/EVTX-ATTACK-SAMPLES --out-dir evtx_all_out --name evtx-attack-samples
casegraph timeline --db evtx_all_out/case.db
```

- Files inventoried: `83` (`3` directories scanned concurrently via `hayabusa v4.5.2`)
- Wall-clock runtime (inventory + Hayabusa + correlation + 11 exports): **`578 ms`**
- Alert collapse: **`196 raw fact(s) -> 3 attack chain(s) (98% collapsed)`**
- Timeline clustering: **`125 observed | 71 undated | 16 cluster(s) | dwell=1d 0h (max cluster)`**
  - Correctly separated disjoint 2019–2021 captures instead of reporting a distorted multi-year dwell span (e.g. `C-1`: 2019-03-19, `42s` log-clear pair; `C-5`: 86-event `psinject` burst; `C-16`: 2021-10-21).
- Blind spot emitted: `Event log clearing detected (indicator removal) — events prior to the clear timestamp may be missing.`

## 2. Live 6-Repository Fleet Audit (`casegraph fleet`)

Executed `zizmor v1.33.1 --offline --format json` and `betterleaks v2.0.3` across all six `h4-labs` repositories, ingested each into its own `case.db`, and ran `casegraph fleet /tmp/fleet_out --format md`:

| Case | Max Severity | Facts | Chains | Correlated | Critical | High |
|---|---|---:|---:|---:|---:|---:|
| `agentir` | INFO | 1 | 0 | 0 | 0 | 0 |
| `agenttap` | LOW | 3 | 1 | 0 | 0 | 0 |
| `asar-census` | INFO | 0 | 0 | 0 | 0 | 0 |
| `casegraph` | LOW | 2 | 1 | 0 | 0 | 0 |
| `mcp-diff` | INFO | 1 | 0 | 0 | 0 | 0 |
| `mcpguard` | HIGH | 2 | 1 | 0 | 0 | 1 |

`casegraph fleet` isolated the single `HIGH` finding across the org (`mcpguard` `cache-poisoning` on `actions/setup-node` omitting `package-manager-cache: false`), which was subsequently fixed.

## 3. 13-Tool Multi-Domain Archive (`demo_v070.tar.gz`)

Combines live `hayabusa v4.5.2` (4 EVTX logs), `opengrep 2.1.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, and `yara 4.6.0` outputs with schema-accurate `suricata-eve`, `zeek-jsonl`, `trivy-json`, `cyclonedx-json`, `cloudtrail-json`, `nuclei-jsonl`, `osv-json`, and `velociraptor-jsonl` fixtures (with mismatched extensions).

- Auto-imported: `12` report formats + auto-executed `hayabusa` (`4` facts)
- Correlations fired: **`11` matched across `14` rules** (`CORR-001,003,007,008,009,010,011,012,013,014`)
- Alert collapse: **`39 raw fact(s) -> 4 attack chain(s) (89% collapsed | 2 correlated | max=CRITICAL)`**
- Top choke point: **`203.0.113.42` (`ip`) disconnects `11/11` high/crit facts (`bridge=12`) across `[cloudtrail-json, nuclei-jsonl, suricata-eve, velociraptor-jsonl]`**
- Kill-chain progression in `CLUSTER C-5` (`2026-12-23`, `3h 8m`): **`Initial Access -> Defense Evasion -> Persistence -> Execution -> Command and Control`**
- Blind spots flagged: event log clearing (`EID 104/1102`) + CloudTrail `StopLogging` tamper.
- Baseline idempotency: `[BASELINE] new=0 resolved=0 unchanged=39 (new_crit=0 new_high=0)` (exit `0`).

## 4. 24-Worker Fuzzing Summary (`v0.7.0`)

| Target | Executions | Rate | Crashes |
|---|---:|---:|---:|
| `FuzzAdapters` (19 parsers) | `453,553` | `82,858/s` | `0` |
| `FuzzSniff` | `1,894,644` | `246,007/s` | `0` |
| `FuzzSafeJoin` (`archive`) | `2,707,613` | `700,169/s` | `0` |
| `FuzzPolicyLoadAndApply` | `254,186` | `26,741/s` | `0` |
| `FuzzParseTimestamp` (`timeline`) | `492,774` | `117,356/s` | `0` |

Total this pass: **`5,802,770` executions, zero crashes** (**`8.98M+` cumulative** across `v0.1.0`–`v0.7.0`).
