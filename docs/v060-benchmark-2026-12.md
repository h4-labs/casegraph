# `casegraph v0.6.0` Verification & Benchmark (December 2026)

End-to-end verification of `casegraph v0.6.0` over a `.tar.gz` triage archive containing scrambled report extensions, live `hayabusa v4.5.2` EVTX detection, expiring `.casegraph.yml` waivers, stateful `--baseline` regression gating, and Sigma v2 rule synthesis.

## Commands

```bash
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa \
  casegraph auto demo_clean.tar.gz --out-dir out1 --name demo-bundle

# Second run against the same archive in a fresh temp extraction dir (exit 0)
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa \
  casegraph auto demo_clean.tar.gz --out-dir out2 --name demo-bundle \
  --baseline out1/case.db --fail-on-chain LOW
```

## Measured Output

- Archive extraction: `16` regular files extracted safely from `demo_clean.tar.gz` (zip-slip, null-byte, drive-letter, symlink, FIFO, and byte-cap checks enforced).
- Auto-imported reports (`8`): `cyclonedx-json`, `zizmor`, `suricata-eve`, `secretscan`, `zeek-jsonl`, `sarif`, `trivy-json`, `yara`.
- Auto-executed collector (`1`): `hayabusa v4.5.2` over 4 public `EVTX-ATTACK-SAMPLES` logs (`19` nodes, `10` edges, `4` facts).
- Correlations: `8` matched across `11` rules (`CORR-001..011`).
- Alert collapse: **`31 raw fact(s) -> 5 attack chain(s) (83% collapsed | 2 correlated | max=CRITICAL)`**:
  - `CHAIN-01` `[CRITICAL]` `[CORR]` `score=595` — `cve:CVE-2026-4242 -> package:pkg:npm/hono@4.0.0 -> file:app.js -> file:package-lock.json -> secret_fp:d04bdcb45583 -> hash:ebb64c... -> domain:beacon.example` (`facts=380 + multi_collector=100 + corr=115`)
  - `CHAIN-02` `[HIGH]` `[single]` `score=44` — Event log clear (`DE_104` + `DE_1102` on `PC01.example.corp`)
  - `CHAIN-03` `[HIGH]` `[CORR]` `score=42` — CI workflow exposure (`.github/workflows/ci.yml`)
  - `CHAIN-04` `[HIGH]` `[single]` `score=22` — `ppldump.exe` Sysmon alert (`MSEDGEWIN10`)
  - `CHAIN-05` `[MEDIUM]` `[single]` `score=10` — `jjs.exe` process injection (`IEWIN7`)
- Baseline idempotency: `[BASELINE] new=0 resolved=0 unchanged=27 (new_crit=0 new_high=0)` (exit `0`).
- Interop bundle (`11` files):
  - `bloodhound-opengraph.json`: `metadata={"source_kind":"Casegraph"}`, `75` nodes, `102` edges, `0` colons in IDs, `0` dangling edges.
  - `attack-navigator.json`: Layer `4.5`, ATT&CK `16`, `7` techniques.
  - `case.stix.json`: `174` deterministic UUIDv5 STIX 2.1 objects.
  - `detected-sigma.yml`: `4` Sigma v2 rules (SHA-256 hashes, domains, globally routable IP `203.0.113.42` with RFC1918 `10.0.0.5` skipped, and non-generic process images `\jjs.exe`, `\ppldump.exe` with `svchost.exe` skipped).
- Expiring waiver test (real `zizmor.exe` JSON + `.casegraph.yml`): reported `EXPIRED WAIVER: rule:ZIZMOR-TEMPLATE-INJECTION (expired 2025-01-01)` and kept the finding active instead of suppressing silently.
- Stdin test: `casegraph sniff -` and `casegraph auto -` correctly detected and ingested Suricata EVE alerts from stdin.
- Workflow hardening: all 4 repo workflows and `action.yml` pinned to commit SHAs with least-privilege `permissions:`, `persist-credentials: false`, and `cache: false` (0 high, 0 medium, 0 informational findings in `zizmor v1.33.1 --offline`).

## Defects Caught & Fixed During `v0.6.0` Verification

1. **Archive `--baseline` drift:** ephemeral `/tmp/casegraph-archive-*` extraction paths leaked into `source_path` and `evidence_files`, causing identical re-runs to show `new=20 resolved=20`. Fixed by normalizing paths relative to the extraction root inside `cmd/casegraph/auto.go` and cross-root stripping inside `internal/diff/diff.go`.
2. **Row-ID coupling in `CORR-*` anchors:** correlation `AnchorRef` values embedded SQLite primary keys (`facts=[13,18]`, `entity=package:35`), which would shift whenever an unrelated file was added. Replaced with sorted content-derived SHA-256 prefixes and canonical entity keys in `internal/correlate/correlate.go`.
3. **Archive relative path broke `hayabusa` auto-run:** after normalizing `evidence_files.path` to relative paths, `pickSkillTargets` returned `evtx` instead of `<extract_dir>/evtx`, and `auto.go` silently skipped collector errors. Fixed `pickSkillTargets` resolution and added `[WARN]` stderr logging.
4. **Noisy Sigma rules:** excluded non-routable/RFC1918/loopback IPs via `net/netip` and generic OS/interpreter binaries from standalone `Image|endswith` Sigma rules.
5. **Stale summary counts after policy filtering:** updated `policy.Apply` to recompute `Summary.FactCount` and `Summary.FactsBySev` and track `MissingExpiryCount`.
