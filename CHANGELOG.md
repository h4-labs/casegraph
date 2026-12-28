# Changelog

All notable changes to `casegraph` are documented here.

## [Unreleased]

## [0.15.0] - 2026-12-27

### Added
- `internal/adapters/bundletrace.go`: reads `vex_assessments` from `bundletrace v0.13.0` reports and downgrades `BT-CVE-001` entries marked `not_affected` to `INFO` during triage.

## [0.14.0] - 2026-12-26

### Added
- **24th adapter (`agentir-case`):** ingests both `agentir v0.10.0` `collect` (`CaseReport` including `AGENTIR-RULES-BACKDOOR-001`) and `reconcile` (`RECON-WIRE-SSRF-001`, `RECON-WIRE-UNICODE-001`) JSON reports with secret scrubbing and IP/domain extraction; wired into `internal/sniff` and `playbooks/ai-agent-audit.yaml`.
- **`CORR-020` & `CORR-021`:** correlate workspace AI rules backdoors / Unicode smuggling with runtime MCP wire violations (`CORR-020`) and MCP SSRF/IMDS config or drift with wire SSRF blocks / cloud / network / Kubernetes alerts (`CORR-021`). Upgraded `CORR-006` to match `MCP-AUDIT-` alongside `MCP-DIFF-`.
- **ATT&CK mappings:** added `T1552.005` (Cloud Instance Metadata API), `T1027` (Obfuscated Files or Information), and `T1546` (Event Triggered Execution) mappings for `CORR-020/021`, `AGENTIR-RULES-BACKDOOR-*`, `AGENTIR-UNICODE-*`, `RECON-WIRE-*`, `MCP-ARG-SSRF-*`, `MCP-RESP-UNI-*`, `MCP-AUDIT-009`, and `MCP-DIFF-011`.
- Regenerated `docs/demo/` static workbench and exports showcasing all 21 correlation rules (`CORR-001..021`).

### Fixed
- `internal/adapters/mcpdiff.go` & `internal/adapters/ocsf.go`: emit canonical `ip` nodes (instead of `domain` nodes) for IP targets such as `169.254.169.254`, preserve `violation.detail` in OCSF 1.3 telemetry, and extract hosts from non-HTTP schemes (`gopher`, `ftp`, `ldap`, `ldaps`, `dict`).
- `internal/sniff/sniff.go`: detect `mcp-diff audit` JSON reports via `MCP-AUDIT-` prefix fallback.

## [0.13.0] - 2026-12-26
- Added `grype-json`, `spdx-json`, and `k8s-audit-jsonl` adapters with `CORR-018`/`CORR-019` and refreshed workbench demo.

## [0.12.0] - 2026-12-26
- Unified `bundletrace` Electron binary/ASAR auditing with `CORR-004`/`015`/`017` and ATT&CK mappings.

## [0.11.0] - 2026-12-26

### Added
- `CORR-017` separating disabled cookie-encryption fuse (`FUSE-005`) paired with `app.asar` isolation/CVE findings (`HIGH`) from `CORR-015` (`CRITICAL`).
- `BT-IPC-003` cross-file privileged IPC bridge pairing into `CORR-015`.
- Regression test `TestElectronCORR015AndCORR017Granularity`.

## [0.10.0] - 2026-12-25
- Added `bundletrace-json` (20th format), `CORR-015`/`CORR-016`, `loads_asar` edge linking, and embedded `bundletrace` offline skill.

## [0.9.0] - 2026-12-24

### Added
- `--window` temporal scoping (default `24h`) and generic OS binary bridge denylist in `internal/chains`, eliminating over-merged chains at `--window 6h` on `EVTX-ATTACK-SAMPLES` (`83` chains, `77.2%` dated collapse vs naive `99%`).
- `SkippedDBs` reporting in `casegraph fleet` so unreadable databases fail visibly rather than vanishing silently.
- Windows `.exe` release support in `action.yml`.

### Fixed
- Replaced the unsorted `[:64]` hub-node cap in `internal/chains` with an exact O(N+M) two-pointer sweep over timestamp-sorted slices.
- Changed `.casegraph.yml` `ignore_paths` matching from broad substring `strings.Contains` to glob/directory-segment boundaries (so `"test"` no longer waives `"contest/auth.go"`).
- Aligned `SECURITY.md` (`16-hex` -> `12-hex` SHA-256 secret prefixes) and `README.md` (`casegraph-out` -> `casegraph-reports` artifact name, honest `--window 24h` caveat).

## [0.8.4] - 2026-12-22
- Previous tagged release.
