# casegraph

![casegraph architecture](docs/architecture.svg)

`casegraph` collapses noisy outputs from existing DFIR, AppSec, secret, CI, SBOM, and IDS tools into ranked attack chains and single-fix choke points — inside one static pure-Go binary (`CGO_ENABLED=0`) over SQLite WAL (`modernc.org/sqlite`), with zero Docker, zero database server, zero CDN, and zero raw secrets stored.

**[Interactive 8-Tab Workbench Demo](https://h4-labs.github.io/casegraph/workbench/)** · **[Static SVG Report](https://h4-labs.github.io/casegraph/)** · [Architecture](docs/ARCHITECTURE.md) · [v0.6.0 Benchmark](docs/v060-benchmark-2026-12.md) · [v0.5.0 Auto Benchmark](docs/v050-auto-benchmark-2026-12.md) · [Real-Repo Dogfood](docs/real-repo-dogfood-2026-12.md) · [EVTX Benchmark](docs/evtx-benchmark-2026-12.md)

## Why It Exists

Security teams already have strong single-purpose CLIs (`opengrep`, `zizmor`, `betterleaks`, `gitleaks`, `trivy`, `syft`/CycloneDX, `hayabusa`, `yara`, `tshark`, Suricata, Zeek, `agentir`, `asar-census`, `mcp-diff`, `agenttap`). What breaks down is stitching 10 disconnected JSON/TSV dumps together to answer three questions:

1. **Which alerts belong to the same incident or attack chain?**
2. **Which single observable (credential, package, file, domain, IP, hash) disconnects the most risk?**
3. **How do I hand that graph straight to BloodHound CE, MITRE ATT&CK Navigator, Sigma, MISP/OpenCTI, or a SIEM?**

## One-Command Usage (`casegraph auto`)

Point `casegraph auto` at a directory, single file, triage archive (`.zip`, `.tar.gz`, `.tgz`), or stdin (`-`). It sniffs 15 formats by content signature, runs matching installed CLIs in parallel (up to 4 workers with single-writer SQLite commits), applies optional `.casegraph.yml` expiring waivers, executes `CORR-001..011`, separates distinct attack chains with explainable score breakdowns and bridge-weighted choke points, writes 11 interop artifacts, and gates CI on correlated chains or **new** regressions against `--baseline`:

```bash
casegraph auto ./evidence-or-repo --out-dir casegraph-out --fail-on-chain CRITICAL
casegraph auto ./triage_bundle.tar.gz --out-dir out --baseline prev.db --fail-on-chain HIGH
casegraph auto ./repo --playbook supply-chain-ci --policy .casegraph.yml --out-dir out
cat eve.json | casegraph auto - --out-dir stdin-out --run-tools=false
casegraph sniff ./dropped-files
casegraph chains --db casegraph-out/case.db
casegraph trace --db casegraph-out/case.db --entity domain:beacon.example --depth 2
casegraph serve --db casegraph-out/case.db --addr 127.0.0.1:8477
```

Real measured output from [docs/v060-benchmark-2026-12.md](docs/v060-benchmark-2026-12.md) (`.tar.gz` archive with mismatched extensions + live `hayabusa v4.5.2` over 4 public `EVTX-ATTACK-SAMPLES` logs + `opengrep 2.1.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, `yara 4.6.0` + Suricata/Zeek/Trivy/CycloneDX fixtures):

```text
[ARCHIVE    ] extracted 16 file(s) from demo_clean.tar.gz
[INVENTORY  ] files=16
[AUTO-IMPORT] cyclonedx-json   (bom_drop.whatever) nodes=3 edges=2 facts=3
[AUTO-IMPORT] zizmor           (ci_drop.txt) nodes=4 edges=0 facts=2
[AUTO-IMPORT] suricata-eve     (ids_stream.log) nodes=6 edges=4 facts=2
[AUTO-IMPORT] secretscan       (leaks_drop.json) nodes=2 edges=1 facts=1
[AUTO-IMPORT] zeek-jsonl       (net_meta.ndjson) nodes=6 edges=1 facts=2
[AUTO-IMPORT] sarif            (sast_drop.dat) nodes=1 edges=0 facts=1
[AUTO-IMPORT] trivy-json       (sca_drop.bin) nodes=4 edges=2 facts=2
[AUTO-IMPORT] yara             (yr_hits.log) nodes=2 edges=0 facts=1
[AUTO-RUN   ] hayabusa         nodes=19 edges=10 facts=4
[FINDINGS   ] correlate            matched=8 new=8 (rules=11)

VERDICT: 31 raw fact(s) -> 5 attack chain(s) (83% collapsed | 2 correlated | max=CRITICAL)
  CHAIN-01 [CRITICAL] [CORR  ] score=595 CRITICAL chain (cve:CVE-2026-4242 -> domain:beacon.example -> package:pkg:npm/hono@4.0.0)
           why : facts=380 + multi_collector=100 + corr=115 (CORR-001,CORR-003,CORR-007,CORR-008,CORR-009,CORR-010,CORR-011)
  CHAIN-02 [HIGH    ] [single] score=44  Important Log File Cleared
  CHAIN-03 [HIGH    ] [CORR  ] score=42  HIGH chain (workflow:.github/workflows/ci.yml)
  CHAIN-04 [HIGH    ] [single] score=22  Proc Exec (Sysmon Alert)
  CHAIN-05 [MEDIUM  ] [single] score=10  Proc Injection

Top Choke-Point Remediations:
  #1 app.js             (file)      disconnects 7/7 high-crit facts | bridge=5 | [sarif,secretscan,yara]
  #2 d04bdcb45583       (secret_fp) disconnects 5/5 high-crit facts | bridge=2 | [secretscan,trivy-json]
  #3 10.0.0.5           (ip)        disconnects 5/5 high-crit facts | bridge=4 | [suricata-eve]
```

## Policy & Baseline Regression Gating (`.casegraph.yml`)

```yaml
version: 1
playbook: supply-chain-ci
fail_on_chain: HIGH
ignore_rules:
  - value: ZIZMOR-UNPINNED-USES
    reason: temporary pin migration
    expires: 2027-06-30
ignore_paths:
  - value: "*_test.go"
    reason: synthetic fixtures
    expires: 2027-12-31
```

Unknown YAML fields are rejected strictly. Expired waivers never suppress findings silently: they remain active and are logged as `EXPIRED WAIVER:`. Combining `--baseline prev.db --fail-on-chain HIGH` fails CI only on **new** facts using content-derived `CORR-*` anchors and root-normalized paths (immune to SQLite row-ID shifts and checkout/archive directory changes).

## GitHub Action (`action.yml`)

```yaml
- uses: h4-labs/casegraph@v0.6.0
  with:
    target: .
    playbook: supply-chain-ci
    policy: .casegraph.yml
    baseline: baseline/case.db
    fail-on-chain-severity: HIGH
```

Downloads the release binary, verifies `SHA256SUMS.txt`, runs `casegraph auto`, writes the Markdown report to `$GITHUB_STEP_SUMMARY`, uploads `casegraph-out` artifacts (HTML, BloodHound OpenGraph, ATT&CK Navigator, STIX 2.1, Sigma v2, OCSF 1.3, SARIF 2.1.0), and gates the PR on correlated chains or new regressions.

## Installation

```bash
brew tap h4-labs/tap && brew install casegraph
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket && scoop install h4-labs/casegraph
go install github.com/h4-labs/casegraph/cmd/casegraph@v0.6.0
```

Prebuilt static binaries (`linux`, `darwin`, `windows`; `amd64`/`arm64`) with `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/h4-labs/casegraph/releases).

## Core Guarantees

1. **Anchored facts only:** SQLite `facts` enforces a foreign key to `skill_runs(id)`, non-empty `source_path`, non-empty `anchor_ref`, and a 64-char lowercase hex `evidence_sha256`. `casegraph verify` re-hashes every cited evidence file on disk.
2. **Zero raw secrets persisted:** `agentir`, `betterleaks`, `gitleaks`, and `trivy-json` normalize credentials to canonical 12-hex SHA-256 `secret_fp` nodes and discard raw values; `yara` strips matched byte strings.
3. **Safe archive extraction & no shell interpolation:** `.zip`/`.tar.gz`/`.tgz` unpack rejects zip-slip, null bytes, absolute drive paths, symlinks, FIFOs, and size/file bombs (`2000` files, `32 MiB`/file, `256 MiB` total). CLI skills execute via `exec.CommandContext` with explicit argv slices.
4. **Deterministic diffs:** correlation anchors hash sorted fact content instead of SQLite row IDs, and archive extraction roots are stripped before persistence.

## Supported Formats (15) & Interop Exports (10)

- **Auto-sniffed inputs (`casegraph sniff` / `casegraph auto`):** `sarif` (CodeQL, Opengrep, Semgrep, Trivy, `asar-census`, etc.; honors `defaultConfiguration.level`), `zizmor`, `secretscan` (Betterleaks v2, Gitleaks v8), `trivy-json`, `cyclonedx-json` (1.4–1.6), `agentir-leakcheck`, `asar-census`, `mcp-diff`, `hayabusa` (`4.5.x`), `suricata-eve`, `zeek-jsonl`, `tshark-tsv`, `yara` (`-r -m -s`), `ocsf-jsonl` (`class_uid: 2004`), and `casegraph-jsonl`.
- **Curated playbooks (`casegraph playbooks`):** `supply-chain-ci`, `ai-agent-audit`, `dfir-host-net`, `electron-hardening`.
- **Multi-tool correlation rules (`CORR-001..011`):** shared 12-hex `secret_fp` across 2+ collectors, deleted/WAL agent secret residue, CI flaw + exposed secret (annotates chains without merging unrelated domains), Electron fuse + runtime abuse, host alert hitting PCAP observable, MCP drift + agent secret, SAST + secret on the same file (incl. Windows/WSL UNC normalization), host/YARA + Suricata/Zeek SHA-256, vulnerable package confirmed in CycloneDX SBOM, and Suricata alert + Zeek/TShark domain or IP.
- **Interop exports:**
  - `opengraph` — SpecterOps BloodHound OpenGraph v8 JSON (`metadata={"source_kind":"Casegraph"}`, colon-free IDs)
  - `navigator` — MITRE ATT&CK Navigator Layer v4.5 JSON (`enterprise-attack`)
  - `stix` — Deterministic UUIDv5 STIX 2.1 bundle (MISP / OpenCTI)
  - `sigma` — Deterministic UUIDv5 Sigma v2 multi-document YAML (skips RFC1918/loopback IPs and generic OS/interpreter binaries)
  - `ocsf` — OCSF 1.3 `class_uid: 2004` JSONL
  - `sarif` — SARIF 2.1.0 with `attack.*` tags
  - `html` — Self-contained report with inline pure-SVG attack-chain diagrams (zero JS/CDN, CSP `default-src 'none'`)
  - `md`, `dot`, `json`
- **Blast-radius trace:** `casegraph trace` traverses edges and fact co-occurrences by hop depth and generates escaped Splunk SPL, KQL, and Zeek `jq` hunt queries.
- **Loopback web console (`127.0.0.1:8477`):** defaults to the **Attack Chains** landing view with alert-collapse KPIs, explainable score breakdowns, choke-point remediation ranking, topological `Entities` DAG with hover neighbor highlighting, cross-graph selection, and direct export links.

## Verification & Fuzzing

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -run='^$' -fuzz=FuzzSniff -fuzztime=4s ./internal/sniff
go test -run='^$' -fuzz=FuzzAdapters -fuzztime=6s ./internal/adapters
go test -run='^$' -fuzz=FuzzParseRule -fuzztime=4s ./internal/correlate
```

Measured (`v0.6.0`): `diff` 97.2%, `trace` 94.8%, `correlate` 92.3%, `chains` 87.7%, `export` 84.2%, `adapters` 81.4%, `sniff` 77.3%, `archive` 76.3%, `planner` 74.7%, `store` 74.2%, `policy` 63.9%, `skill` 62.8%, `web` 61.8%; cumulative fuzz runs across `v0.1.0`–`v0.5.1`: **3.18M+ executions, zero crashes** (`FuzzAdapters` 1,552,146, `FuzzSniff` 746,907, `FuzzParseRule` 569,270, `FuzzParseSpec` 319,260).

## Limitations

- Tested live against `opengrep 2.1.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, `yara 4.6.0`, `tshark 4.6.10`, `agentir 0.8.0`, `asar-census`, and `hayabusa v4.5.2` (with `hayabusa-rules` over public `EVTX-ATTACK-SAMPLES` logs). `suricata-eve`, `zeek-jsonl`, `trivy-json`, `cyclonedx-json`, `gitleaks`, `mcp-diff`, and `ocsf-jsonl` are validated against schema-accurate fixtures and fuzzing rather than live daemons here.
- `hayabusa` auto-execution requires `HAYABUSA_RULES_DIR` pointing at `hayabusa-rules/hayabusa`.
- The embedded web console is read-only with no authentication (binds to `127.0.0.1` and rejects foreign `Host` headers). Do not expose it directly on untrusted networks.
- `casegraph auto` creates a fresh database in `--out-dir` on each run; `v0.4.0+` adds `'package'` and `'cve'` to `nodes.kind`.

## License

MIT — see [LICENSE](LICENSE).
