# casegraph

`casegraph` is a single-binary, pure-Go (`CGO_ENABLED=0`) local workbench for DFIR triage, supply-chain auditing, and threat-intel export. Instead of building a monolithic scanner from scratch, it composes existing CLI tools through open YAML skill specs over one SQLite WAL database (`modernc.org/sqlite`), correlates findings across collectors with declarative YAML rules (`CORR-001..011`), traverses blast radius with generated SPL/KQL/Zeek hunt queries (`casegraph trace`), tags results with MITRE ATT&CK techniques, exports OCSF 1.3, STIX 2.1, SARIF 2.1.0, and self-contained HTML, and serves an embedded loopback web console (`go:embed`, zero CDN).

## What It Solves

Running `agentir`, `asar-census`, `betterleaks`, `gitleaks`, `zizmor`, `hayabusa`, `tshark`, `yara`, `mcp-diff`, and `agenttap` separately leaves disconnected files with no shared entity graph, no cross-tool correlation, inconsistent secret redaction, and no integrity baseline on source evidence. `casegraph` runs CLIs directly via `exec.CommandContext` (no shell) or imports pre-collected outputs (`casegraph import`), enforces two invariants in SQLite, and links everything into one auditable graph:

1. **Anchored facts only:** `facts` enforces a foreign key to `skill_runs(id)`, non-empty `source_path`, non-empty `anchor_ref` (for example `line:10-10:audit:template-injection`, `frame:1`, `offset:0x4:FUSE-004`, or `corr:CORR-001:entity=secret_fp:86333bcf474c:facts=[3,14]`), and a 64-character lowercase hex `evidence_sha256`. Unanchored claims cannot be inserted.
2. **Zero raw secrets persisted:** Secret-bearing adapters (`agentir-leakcheck`, `secretscan` for Betterleaks v2 and Gitleaks v8) normalize credentials to canonical 12-hex SHA-256 fingerprints (`secret_fp`), drop raw credential fields recursively, and scrub text via `internal/redact`. `yara` strips matched byte strings after offset/identifier capture.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SKILL_SPEC.md](docs/SKILL_SPEC.md).

## Installation

Download a static binary (`linux`, `darwin`, `windows`; `amd64`/`arm64`) and verify against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/h4-labs/casegraph/releases), or install via:

```bash
brew tap h4-labs/tap && brew install casegraph
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket && scoop install h4-labs/casegraph
CGO_ENABLED=0 go build -trimpath -o casegraph ./cmd/casegraph
```

## Quick Start

```bash
casegraph skills list
casegraph init --db case.db --name demo --target /path/to/evidence
casegraph run --db case.db --skill all
casegraph import --db case.db --parser yara --file yara.txt
casegraph import --db case.db --parser mcp-diff --file mcp-diff.json
casegraph import --db case.db --parser ocsf-jsonl --file agenttap.ocsf.jsonl
casegraph correlate --db case.db
casegraph timeline --db case.db
casegraph diff --before mon.db --after fri.db --format md
casegraph verify --db case.db
casegraph export --db case.db --format ocsf --out case.ocsf.jsonl
casegraph export --db case.db --format sarif --out case.sarif.json
casegraph export --db case.db --format html --out case.html
casegraph import --db case.db --parser sarif --file opengrep.sarif.json
casegraph import --db case.db --parser suricata-eve --file eve.json
casegraph import --db case.db --parser zeek-jsonl --file dns.log
casegraph import --db case.db --parser trivy-json --file trivy.json
casegraph import --db case.db --parser cyclonedx-json --file sbom.cdx.json
casegraph trace --db case.db --entity domain:beacon.example --depth 2
casegraph export --db case.db --format stix --out case.stix.json
casegraph serve --db case.db --addr 127.0.0.1:8477
```

## Multi-Tool Correlation Output (Synthetic Live Fixture)

Running `agentir 0.8.0`, `asar-census`, `tshark 4.6.10`, imported `yara 4.6.0`, `mcp-diff`, and `betterleaks` JSON on one synthetic case triggers `CORR-001`, `CORR-004`, and `CORR-006` (while `CORR-002` correctly stays silent on `LIVE_TEXT` with `deleted_or_sidecar=false`):

```text
[FINDINGS   ] correlate            matched=3 new=3 (rules=6)
| CRITICAL | `AGENTIR-GITHUB_PAT`    | `T1552.001`        | Exposed github_pat (86333bcf474c) in LIVE_TEXT | ... | `layer:LIVE_TEXT:fp:86333bcf474c` |
| CRITICAL | `CORR-001`              | `T1552.001`        | Cross-store secret persistence across multiple collectors (secret_fp:86333bcf474c) | ... | `corr:CORR-001:entity=secret_fp:86333bcf474c:facts=[3,14]` |
| CRITICAL | `CORR-004`              | `T1574.006, T1059` | Under-hardened Electron fuse paired with runtime abuse telemetry | ... | `corr:CORR-004:facts=[5,6,12]` |
| HIGH     | `YARA-ELECTRONENVABUSE` | `T1574.006`        | ElectronEnvAbuse: References ELECTRON_RUN_AS_NODE environment override | ... | `offset:0x7:$s:rule:ElectronEnvAbuse` |
| HIGH     | `MCP-DIFF-001`          | `T1195.002, T1059` | Tool description drift detected | ... | `mcp-diff:1:MCP-DIFF-001:evil.example` |
| HIGH     | `SECRET-GITHUB-PAT`     | `T1552.001`        | GitHub PAT in .env (fp:86333bcf474c) | ... | `line:1:rule:github-pat` |
| MEDIUM   | `CORR-006`              | `T1195.002, T1552.001` | MCP configuration or tool drift paired with local agent credentials | ... | `corr:CORR-006:facts=[3,13]` |
```

## Embedded Skills & Import Parsers

| Skill / Parser ID | Tool / Format | Mode |
|---|---|---|
| `builtin-inventory` | Pure Go SHA-256 + magic header indexer | `run` (zero deps) |
| `agentir-leakcheck` | `agentir` (`>= 0.8.0`) | `run` / `import` |
| `asar-census` | `asar-census` (`>= 0.2.x`) | `run` / `import` |
| `betterleaks` / `secretscan` | `betterleaks` (`2.0.x`, `--redact`) | `run` / `import` |
| `gitleaks` / `secretscan` | `gitleaks` (`8.x`) | `run` / `import` |
| `zizmor` | `zizmor` (`1.33.x`, `--offline`) | `run` / `import` |
| `hayabusa` | `hayabusa` (`4.5.x`, `dfir-timeline -t jsonl`) | `run` / `import` |
| `tshark` / `tshark-tsv` | `tshark` (`4.6.x`) | `run` / `import` |
| `mcp-diff` | `mcp-diff` (`0.3.x` JSON report) | `import` |
| `yara` | `yara` (`4.6.x`, `-r -m -s`, strips matched bytes) | `import` |
| `ocsf-jsonl` | OCSF 1.3 `class_uid: 2004` (incl. `agenttap` logs) | `import` |
| `sarif` | Universal SARIF 2.1.0 (CodeQL, Opengrep, Semgrep, Trivy, `asar-census`, etc.; honors `defaultConfiguration.level`) | `import` |
| `suricata-eve` | Suricata `eve.json` JSONL (`alert`, `dns`, `http`, `tls`, `fileinfo`) | `import` |
| `zeek-jsonl` | Zeek JSONL logs (`conn`, `dns`, `http`, `ssl`, `notice`, `files`) | `import` |
| `trivy-json` | Native Trivy JSON (vulnerabilities, secrets hashed to 12-hex `secret_fp`, misconfigs) | `import` |
| `cyclonedx-json` | CycloneDX 1.4–1.6 JSON SBOM (components, dependency edges, vulnerabilities) | `import` |
| `casegraph-jsonl` | Open custom tool JSONL (`docs/SKILL_SPEC.md`) | `import` / custom YAML |

## Embedded Multi-Tool Correlation Rules (`correlations/*.yaml`)

- `CORR-001` (`CRITICAL`, `T1552.001`): Same canonical 12-hex `secret_fp` reported by 2+ collectors.
- `CORR-002` (`HIGH`, `T1070`): Deleted/WAL/freeblock/rollback-journal credential residue (`deleted_or_sidecar=true`).
- `CORR-003` (`HIGH`, `T1195.002`): High-risk GitHub Actions findings paired with exposed credential fingerprints.
- `CORR-004` (`CRITICAL`, `T1574.006`): `RunAsNode` or `NODE_OPTIONS` fuse enabled paired with matching Hayabusa/YARA telemetry.
- `CORR-005` (`HIGH`, `T1071.001`/`T1071.004`): Host alert text referencing a domain or IP captured by `tshark`.
- `CORR-006` (`MEDIUM`, `T1195.002`): `mcp-diff` rug-pull/endpoint drift paired with exposed AI coding agent credentials.
- `CORR-007` (`HIGH`, `T1552.001`/`T1059`): Static analysis finding (`SARIF-`/`ZIZMOR-`) and exposed secret (`SECRET-`/`AGENTIR-`) anchored to the same file path.
- `CORR-008` (`CRITICAL`, `T1071.001`): Host/YARA/OCSF detection and Suricata/Zeek `fileinfo`/`files` record share the exact same SHA-256 `hash` entity.
- `CORR-009` (`HIGH`, `T1195.002`/`T1190`): Vulnerable package (`TRIVY-CVE-`/`TRIVY-GHSA-`/`SBOM-VULN-`) confirmed in a CycloneDX SBOM (`SBOM-COMP`).
- `CORR-010` (`HIGH`, `T1071.004`/`T1071.001`): Suricata IDS alert (`SURICATA-ALERT-*`) shares a `domain` observable with Zeek/TShark telemetry.
- `CORR-011` (`HIGH`, `T1071.001`): Suricata IDS alert (`SURICATA-ALERT-*`) shares an `ip` observable with Zeek/TShark telemetry.

Custom YAML correlation rules can be overlaid with `--correlations-dir`.

## Exports & Web Console

- Exports: `json`, `sarif` (2.1.0 with `attack.*` tags), `ocsf` (OCSF 1.3 `class_uid: 2004` JSONL), `stix` (deterministic UUIDv5 STIX 2.1 bundle for MISP/OpenCTI), `html` (self-contained static report, zero CDN/JS, inline CSP), `dot`, and `md`.
- Blast-radius trace: `casegraph trace --db case.db --entity <kind:key|query> --depth 2` (BFS over directed edges + fact co-occurrence; emits Splunk SPL, KQL, and Zeek `jq` hunt queries from verified observables).
- Web UI (`127.0.0.1:8477` default): tabs for `Investigation`, `Entities` (pan/zoom, `Reset View`, cross-graph click highlighting, and 2-hop `Trace Blast Radius` inspector button), `Correlations`, `Timeline`, `ATT&CK`, `Facts`, and `Skills`, plus `JSON`/`SARIF`/`OCSF`/`STIX`/`HTML`/`MD` export links.
- Benchmarks: [docs/evtx-benchmark-2026-12.md](docs/evtx-benchmark-2026-12.md) (`hayabusa v4.5.2` + `hayabusa-rules` over six public `sbousseaden/EVTX-ATTACK-SAMPLES` logs) and [docs/multi-tool-benchmark-2026-12.md](docs/multi-tool-benchmark-2026-12.md) (live `opengrep 2.1.0` + `zizmor 1.33.1` + `betterleaks 2.0.3` + `yara 4.6.0` + Suricata/Zeek/Trivy/CycloneDX fixtures, 7/7 applicable `CORR-*` rules fired, 112 valid STIX 2.1 objects, 0 raw secret leaks).

## Verification & Fuzzing

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -run='^$' -fuzz=FuzzParseRule -fuzztime=4s ./internal/correlate
go test -run='^$' -fuzz=FuzzAdapters -fuzztime=4s ./internal/adapters
```

Local run results (`v0.4.0`): `diff` 96.9%, `trace` 94.7%, `correlate` 91.5%, `export` 87.1%, `adapters` 81.4%, `planner` 74.7%, `store` 74.2%, `skill` 62.8%, `web` 60.6%, `redact` 50.0%, `cmd/casegraph` 47.6%, `attack` 34.4%; cumulative fuzz runs across `v0.1.0`–`v0.4.0`: `FuzzAdapters` 1,552,146 execs (15 parsers), `FuzzParseRule` 569,270 execs, `FuzzParseSpec` 319,260 execs (**2.44M+ total**, zero crashes).

## Limitations

- Tested live against `agentir 0.8.0`, `asar-census`, `tshark 4.6.10`, `yara 4.6.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, `opengrep 2.1.0` (SARIF), and `hayabusa v4.5.2` (with `Yamato-Security/hayabusa-rules` over six public `sbousseaden/EVTX-ATTACK-SAMPLES` logs, plus `asar-census --format sarif` round-trip). `suricata-eve`, `zeek-jsonl`, `trivy-json`, `cyclonedx-json`, `gitleaks` (`8.x`), `mcp-diff`, and `ocsf-jsonl` import formats are verified against schema-accurate fixtures and fuzzing rather than live daemons/captures in this repo.
- `v0.4.0` adds `'package'` and `'cve'` to the SQLite `nodes.kind` `CHECK` constraint; initialize a fresh database when importing Trivy JSON or CycloneDX SBOM files.
- The embedded web console is read-only and has no authentication; it binds to `127.0.0.1` by default and rejects foreign `Host` headers. Do not expose it directly on untrusted networks.
- `builtin-inventory` skips symlinks, `.git`/`node_modules`/`__pycache__`/`.venv`/`venv`, files larger than 256 MiB, and stops after 5,000 files.

## License

MIT — see [LICENSE](LICENSE).
