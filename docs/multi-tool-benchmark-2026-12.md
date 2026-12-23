# Multi-Tool Correlation & STIX 2.1 Benchmark (`v0.4.0`, December 2026)

Reproducible read-only integration run combining live CLI executions (`opengrep 2.1.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, `yara 4.6.0`) and schema-accurate synthetic imports (`suricata-eve`, `zeek-jsonl`, `trivy-json`, `cyclonedx-json`) inside one SQLite WAL database. No untrusted binaries or real credentials were used; the synthetic GitHub token was assembled at runtime and discarded.

## Real Tool Outputs vs. Schema Fixtures

- **Executed live:** `builtin-inventory` (pure Go), `opengrep 2.1.0` (`--sarif`), `zizmor.exe 1.33.1` (`--offline --format json`), `betterleaks.exe 2.0.3` (`--redact`), `yara 4.6.0` (`-r -m -s`).
- **Schema fixtures imported:** `suricata-eve` (`alert` + `fileinfo`), `zeek-jsonl` (`dns` + `files`), `trivy-json` (vulnerability + secret sharing the runtime synthetic token), `cyclonedx-json` (1.5 SBOM sharing `pkg:npm/hono@4.0.0`).
- **EVTX benchmark:** covered separately in [evtx-benchmark-2026-12.md](evtx-benchmark-2026-12.md) using `hayabusa v4.5.2` and `sbousseaden/EVTX-ATTACK-SAMPLES`.

## Measured Results (`casegraph v0.4.0`)

- Evidence files verified: `4 OK, 0 mismatch/missing`
- Graph totals: `17` entities, `15` directed edges, `10` skill runs (`10 FINDINGS`), `23` anchored facts (`4 CRITICAL`, `12 HIGH`, `1 MEDIUM`, `6 INFO`)
- Multi-tool correlations fired: `8` matched across `11` embedded rules — `CORR-001`, `CORR-003`, `CORR-007`, `CORR-008`, `CORR-009`, `CORR-010`, `CORR-011` (`CORR-011` matched both `10.0.0.5` and `203.0.113.42`)
- `casegraph trace --entity domain:beacon.example --depth 2`: returned 5 nodes, 6 edges, 9 facts, 2 ATT&CK techniques, plus SPL, KQL, and Zeek `jq` hunt queries
- `casegraph trace --entity pkg:npm/hono@4.0.0 --depth 2`: traversed `package -> cve -> file -> secret_fp` (6 nodes, 5 edges, 9 facts, 3 ATT&CK techniques)
- Exports generated:
  - `stix.json` (63 KiB, `112` STIX 2.1 objects: `1 identity`, `1 vulnerability`, `1 domain-name`, `9 file`, `2 ipv4-addr`, `2 software`, `72 relationship`, `17 indicator`, `6 attack-pattern`, `1 report`; every ID validated as UUIDv5, zero dangling references)
  - `ocsf.jsonl` (25 KiB)
  - `sarif.json` (25 KiB)
  - `html` (18 KiB, zero external assets/JS)
  - `md` (5.0 KiB)
- Raw secret scan across SQLite DB, WAL, STIX, HTML, OCSF, SARIF, and Markdown: `0` matches

## Cross-Tool Defects Caught and Fixed

1. **`nodes.kind` SQLite `CHECK` rejected `package` and `cve`:** unit tests only inspected parser deltas in memory. Added `'package','cve'` to `internal/store/schema.go` and a SQLite persistence test in `internal/adapters/v040_test.go`.
2. **Opengrep SARIF severity fell back to `INFO`:** `opengrep 2.1.0` records rule severity under `tool.driver.rules[].defaultConfiguration.level` rather than `results[].level`. Fixed `ParseSARIF` to use `defaultConfiguration.level` as fallback (`HIGH` for `error`).
3. **Windows/WSL UNC path mismatch broke `CORR-007`:** running Windows `betterleaks.exe` against a WSL file emitted `\\wsl.localhost\kali-linux\tmp\...`, which did not join with Linux `opengrep`'s `/tmp/...`. Normalized `//wsl.localhost/<distro>/` and `//wsl$/<distro>/` prefixes on Linux in `redact.CleanTargetPath`.
4. **YARA hits did not bridge to Suricata/Zeek hashes (`CORR-008`):** `ParseYARA` now attaches the known evidence SHA-256 `hash` entity and `has_sha256` edge when present in `pc.KnownHashes`.
5. **INFO-only Suricata telemetry noise prevention:** Suricata alerts now emit `SURICATA-ALERT-<sid>` so `CORR-010`/`CORR-011` only trigger on IDS alerts, not routine `SURICATA-DNS` vs `ZEEK-DNS` pairs.
