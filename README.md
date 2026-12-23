# casegraph

![casegraph architecture](docs/architecture.svg)

`casegraph` collapses noisy outputs from existing DFIR, AppSec, secret, CI, SBOM, and IDS tools into ranked attack chains and single-fix choke points — inside one static pure-Go binary (`CGO_ENABLED=0`) over SQLite WAL (`modernc.org/sqlite`), with zero Docker, zero database server, zero CDN, and zero raw secrets stored.

**[Interactive 8-Tab Workbench Demo](https://h4-labs.github.io/casegraph/workbench/)** · **[Static SVG Report](https://h4-labs.github.io/casegraph/)** · [Architecture](docs/ARCHITECTURE.md) · [v0.5.0 Auto Benchmark](docs/v050-auto-benchmark-2026-12.md) · [Real-Repo Dogfood](docs/real-repo-dogfood-2026-12.md) · [EVTX Benchmark](docs/evtx-benchmark-2026-12.md)

## Why It Exists

Security teams already have strong single-purpose CLIs (`opengrep`, `zizmor`, `betterleaks`, `gitleaks`, `trivy`, `syft`/CycloneDX, `hayabusa`, `yara`, `tshark`, Suricata, Zeek, `agentir`, `asar-census`, `mcp-diff`, `agenttap`). What breaks down is stitching 10 disconnected JSON/TSV dumps together to answer three questions:

1. **Which alerts belong to the same incident or attack chain?**
2. **Which single observable (credential, package, file, domain, IP, hash) disconnects the most risk?**
3. **How do I hand that graph straight to BloodHound CE, MITRE ATT&CK Navigator, MISP/OpenCTI, or a SIEM?**

## One-Command Usage (`casegraph auto`)

Point `casegraph auto` at any directory of logs, scanner dumps (even with arbitrary extensions), repo files, or EVTX captures. It sniffs 15 formats by content signature, runs matching installed CLIs, executes `CORR-001..011`, ranks attack chains and choke points, emits all interop exports, and optionally fails CI only on **correlated** chains:

```bash
casegraph auto ./evidence-or-repo --out-dir casegraph-out --fail-on-chain CRITICAL
casegraph auto ./repo --playbook supply-chain-ci --out-dir out
casegraph sniff ./dropped-files
casegraph chains --db casegraph-out/case.db
casegraph trace --db casegraph-out/case.db --entity domain:beacon.example --depth 2
casegraph serve --db casegraph-out/case.db --addr 127.0.0.1:8477
```

Real measured output from [docs/v050-auto-benchmark-2026-12.md](docs/v050-auto-benchmark-2026-12.md) (mismatched extensions + live `opengrep 2.1.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, `yara 4.6.0`, `hayabusa v4.5.2` over 4 public `EVTX-ATTACK-SAMPLES` logs + Suricata/Zeek/Trivy/CycloneDX fixtures):

```text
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
[FINDINGS   ] correlate        matched=8 new=8 (rules=11)

VERDICT: 31 raw fact(s) -> 4 attack chain(s) (87% collapsed | 1 correlated | max=CRITICAL)
  CHAIN-01 [CRITICAL] [CORR  ] score=674 CRITICAL chain (cve:CVE-2026-4242 -> domain:beacon.example -> package:pkg:npm/hono@4.0.0)
  CHAIN-02 [HIGH    ] [single] score=44  Important Log File Cleared
  CHAIN-03 [HIGH    ] [single] score=22  Proc Exec (Sysmon Alert)
  CHAIN-04 [MEDIUM  ] [single] score=10  Proc Injection

Top Choke-Point Remediations:
  #1 /tmp/cg_auto_in/app.js  (file)      disconnects 7/7 high-crit facts across [sarif,secretscan,yara]
  #2 d04bdcb45583            (secret_fp) disconnects 5/5 high-crit facts across [secretscan,trivy-json]
  #3 10.0.0.5                (ip)        disconnects 5/5 high-crit facts across [suricata-eve]
```

## GitHub Action (`action.yml`)

```yaml
- uses: h4-labs/casegraph@v0.5.0
  with:
    target: .
    playbook: supply-chain-ci
    fail-on-chain-severity: HIGH
```

Downloads the release binary, verifies `SHA256SUMS.txt`, runs `casegraph auto`, writes the Markdown report to `$GITHUB_STEP_SUMMARY`, uploads `casegraph-out` artifacts (HTML, BloodHound OpenGraph, ATT&CK Navigator, STIX 2.1, OCSF 1.3, SARIF 2.1.0), and gates the PR on correlated attack chains.

## Installation

```bash
brew tap h4-labs/tap && brew install casegraph
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket && scoop install h4-labs/casegraph
go install github.com/h4-labs/casegraph/cmd/casegraph@v0.5.0
```

Prebuilt static binaries (`linux`, `darwin`, `windows`; `amd64`/`arm64`) with `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/h4-labs/casegraph/releases).

## Core Guarantees

1. **Anchored facts only:** SQLite `facts` enforces a foreign key to `skill_runs(id)`, non-empty `source_path`, non-empty `anchor_ref`, and a 64-char lowercase hex `evidence_sha256`. `casegraph verify` re-hashes every cited evidence file on disk.
2. **Zero raw secrets persisted:** `agentir`, `betterleaks`, `gitleaks`, and `trivy-json` normalize credentials to canonical 12-hex SHA-256 `secret_fp` nodes and discard raw values; `yara` strips matched byte strings.
3. **No shell interpolation:** CLI skills execute directly via `exec.CommandContext` with explicit argv slices.

## Supported Formats (15) & Interop Exports (9)

- **Auto-sniffed inputs (`casegraph sniff` / `casegraph auto`):** `sarif` (CodeQL, Opengrep, Semgrep, Trivy, `asar-census`, etc.; honors `defaultConfiguration.level`), `zizmor`, `secretscan` (Betterleaks v2, Gitleaks v8), `trivy-json`, `cyclonedx-json` (1.4–1.6), `agentir-leakcheck`, `asar-census`, `mcp-diff`, `hayabusa` (`4.5.x`), `suricata-eve`, `zeek-jsonl`, `tshark-tsv`, `yara` (`-r -m -s`), `ocsf-jsonl` (`class_uid: 2004`), and `casegraph-jsonl`.
- **Curated playbooks (`casegraph playbooks`):** `supply-chain-ci`, `ai-agent-audit`, `dfir-host-net`, `electron-hardening`.
- **Multi-tool correlation rules (`CORR-001..011`):** shared 12-hex `secret_fp` across 2+ collectors, deleted/WAL agent secret residue, CI flaw + exposed secret, Electron fuse + runtime abuse, host alert hitting PCAP observable, MCP drift + agent secret, SAST + secret on the same file (incl. Windows/WSL UNC normalization), host/YARA + Suricata/Zeek SHA-256, vulnerable package confirmed in CycloneDX SBOM, and Suricata alert + Zeek/TShark domain or IP.
- **Interop exports:**
  - `opengraph` — SpecterOps BloodHound OpenGraph v8 JSON (`metadata={"source_kind":"Casegraph"}`, colon-free IDs)
  - `navigator` — MITRE ATT&CK Navigator Layer v4.5 JSON (`enterprise-attack`)
  - `stix` — Deterministic UUIDv5 STIX 2.1 bundle (MISP / OpenCTI)
  - `ocsf` — OCSF 1.3 `class_uid: 2004` JSONL
  - `sarif` — SARIF 2.1.0 with `attack.*` tags
  - `html` — Self-contained report with inline pure-SVG attack-chain diagrams (zero JS/CDN, CSP `default-src 'none'`)
  - `md`, `dot`, `json`
- **Blast-radius trace:** `casegraph trace` traverses edges and fact co-occurrences by hop depth and generates escaped Splunk SPL, KQL, and Zeek `jq` hunt queries.
- **Loopback web console (`127.0.0.1:8477`):** defaults to the **Attack Chains** landing view with alert-collapse KPIs, choke-point remediation ranking, interactive chain SVG cards, pan/zoom graphs, cross-graph highlighting, and direct export links.

## Verification & Fuzzing

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -run='^$' -fuzz=FuzzSniff -fuzztime=4s ./internal/sniff
go test -run='^$' -fuzz=FuzzAdapters -fuzztime=6s ./internal/adapters
go test -run='^$' -fuzz=FuzzParseRule -fuzztime=4s ./internal/correlate
```

Measured (`v0.5.0`): `diff` 96.9%, `trace` 94.8%, `correlate` 91.5%, `chains` 87.7%, `export` 83.3%, `adapters` 81.4%, `sniff` 77.3%, `planner` 74.7%, `store` 74.2%, `skill` 62.8%, `web` 61.5%; cumulative fuzz runs across `v0.1.0`–`v0.5.0`: **3.18M+ executions, zero crashes** (`FuzzAdapters` 1,552,146, `FuzzSniff` 746,907, `FuzzParseRule` 569,270, `FuzzParseSpec` 319,260).

## Limitations

- Tested live against `opengrep 2.1.0`, `zizmor 1.33.1`, `betterleaks 2.0.3`, `yara 4.6.0`, `tshark 4.6.10`, `agentir 0.8.0`, `asar-census`, and `hayabusa v4.5.2` (with `hayabusa-rules` over public `EVTX-ATTACK-SAMPLES` logs). `suricata-eve`, `zeek-jsonl`, `trivy-json`, `cyclonedx-json`, `gitleaks`, `mcp-diff`, and `ocsf-jsonl` are validated against schema-accurate fixtures and fuzzing rather than live daemons here.
- `hayabusa` auto-execution requires `HAYABUSA_RULES_DIR` pointing at `hayabusa-rules/hayabusa`.
- The embedded web console is read-only with no authentication (binds to `127.0.0.1` and rejects foreign `Host` headers). Do not expose it directly on untrusted networks.
- `casegraph auto` creates a fresh database in `--out-dir` on each run; `v0.4.0+` adds `'package'` and `'cve'` to `nodes.kind`.

## License

MIT — see [LICENSE](LICENSE).
