# casegraph

[![CI](https://github.com/h4-labs/casegraph/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/casegraph/actions/workflows/ci.yml)

![casegraph architecture](docs/architecture.svg)

`casegraph` merges outputs from DFIR, AppSec, cloud, secret, CI, SBOM, and IDS tools into ranked chains, temporal session clusters, and choke-point observables inside a local SQLite WAL database (`modernc.org/sqlite`) — no server, no Docker, no CDN, and no raw secrets stored.

**[Interactive 8-Tab Workbench Demo](https://h4-labs.github.io/casegraph/workbench/)** · **[Static SVG Report](https://h4-labs.github.io/casegraph/)** · [Architecture](docs/ARCHITECTURE.md) · [AI-Agent IR Replay](docs/ai-agent-ir-replay-2026-12.md) · [v0.7.0 Scale & Fleet Benchmark](docs/v070-scale-benchmark-2026-12.md) · [v0.6.0 Benchmark](docs/v060-benchmark-2026-12.md) · [Real-Repo Dogfood](docs/real-repo-dogfood-2026-12.md) · [EVTX Benchmark](docs/evtx-benchmark-2026-12.md)

## Why It Exists

Security teams already have strong single-purpose CLIs (`opengrep`, `zizmor`, `betterleaks`, `gitleaks`, `trivy`, `osv-scanner`, `syft`/CycloneDX, `nuclei`, `hayabusa`, `velociraptor`, `yara`, `tshark`, Suricata, Zeek, AWS CloudTrail, `agentir`, `asar-census`, `mcp-diff`, `agenttap`). What breaks down is stitching disconnected JSON/JSONL/TSV dumps together to answer four questions:

1. **Which alerts belong to the same incident or kill-chain session?**
2. **Which single observable (credential, package, file, domain, IP, hash) disconnects the most risk?**
3. **Where are our telemetry blind spots (e.g. cleared EVTX logs, CloudTrail `StopLogging`, IDS alerts without host logs)?**
4. **How do we hand that graph straight to BloodHound CE, MITRE ATT&CK Navigator, Sigma, MISP/OpenCTI, or a SIEM?**

## One-Command Usage

```bash
casegraph auto ./triage_bundle.tar.gz --out-dir out --baseline prev.db --window 6h --fail-on-chain HIGH
casegraph auto ./repo --playbook supply-chain-ci --policy .casegraph.yml --allow-generic-bridges=false --out-dir out
cat eve.json | casegraph auto - --out-dir stdin-out --run-tools=false
casegraph timeline --db out/case.db [--format text|json|md]
casegraph fleet ./org-case-dbs --format md
casegraph policy init --out .casegraph.yml
casegraph trace --db out/case.db --entity ip:203.0.113.42 --depth 2
casegraph serve --db out/case.db --addr 127.0.0.1:8477
# Lower-level plumbing: init, run, import, correlate, diff, status, export, plan, chains, skills, version
```

Historical measured output from [docs/v070-scale-benchmark-2026-12.md](docs/v070-scale-benchmark-2026-12.md) (`demo_v070.tar.gz` — mismatched extensions, live `hayabusa v4.5.2` + `opengrep 2.1.0` + `zizmor 1.33.1` + `betterleaks 2.0.3` + `yara 4.6.0` + CloudTrail/Nuclei/OSV/Velociraptor/Suricata/Zeek/Trivy/CycloneDX fixtures; the live Pages workbench uses the expanded `demo_v082.tar.gz` bundle with `22` files, `41` facts, and `3` chains):

```text
[ARCHIVE    ] extracted 20 file(s) from demo_v070.tar.gz
[FINDINGS   ] correlate            matched=11 new=11 (rules=14)
[BASELINE   ] new=0 resolved=0 unchanged=39 (new_crit=0 new_high=0)

VERDICT: 39 raw fact(s) -> 4 attack chain(s) (89% collapsed | 2 correlated | max=CRITICAL)
  CHAIN-01 [CRITICAL] [CORR  ] score=992 CRITICAL chain (cve:CVE-2026-4242 -> domain:beacon.example -> package:pkg:npm/hono@4.0.0)
           why : facts=632 + multi_collector=200 + corr=160 (CORR-001,CORR-003,CORR-007,CORR-008,CORR-009,CORR-010,CORR-011,CORR-012,CORR-013,CORR-014)

Top Choke-Point Remediations:
  #1 203.0.113.42 (ip) disconnects 11/11 high-crit facts | bridge=12 | [cloudtrail-json,nuclei-jsonl,suricata-eve,velociraptor-jsonl]

TIMELINE: 12 observed | 27 undated | 5 cluster(s) | dwell=3h 8m (max cluster)
  CLUSTER C-5  2026-12-23T14:01:20Z .. 2026-12-23T17:10:01Z  (3h 8m | 6 events | max=CRITICAL) Initial Access -> Defense Evasion -> Persistence -> Execution -> Command and Control
  BLIND SPOTS:
    - Event log clearing detected (indicator removal) — events prior to the clear timestamp may be missing.
    - CloudTrail/logging tampering detected — cloud audit history after this event cannot be assumed complete.
```

On the full public `EVTX-ATTACK-SAMPLES` corpus (`311` files, `647` facts — see the honest [per-temporal-cluster audit](docs/evtx-cluster-audit-2026-12.md)), naive entity union-find collapses `647` → `2` (`99%`) **only because shared lab VMs (`MSEDGEWIN10`, `IEWIN7`) and generic OS binaries (`powershell.exe`, `notepad.exe`) bridge 79 disjoint 2019–2022 sessions into `CHAIN-01`**. At default `--window 24h`, `11` over-merged chains still remain; scoped to `--window 6h` with generic OS binary bridge denylisting, over-merged chains drop to **`0`** (`83` chains, **`77.2%`** dated collapse).

## Multi-Case Portfolio Rollup (`casegraph fleet`)

Point `casegraph fleet` at any directory holding per-repo or per-host `case.db` files to rank risk across the org and highlight shared `secret_fp`, `package`, `cve`, `hash`, `domain`, and `ip` observables appearing in 2+ cases.

## Policy & Baseline Regression Gating (`.casegraph.yml`)

Generate a starter policy with `casegraph policy init --out .casegraph.yml`. Unknown YAML fields are rejected strictly, expired waivers remain active loudly (`EXPIRED WAIVER:`), base waivers trigger `CORR-*` recomputation in memory so orphaned correlations never trip `--fail-on-chain` (while `case.db` preserves raw evidence), explicit `--db <existing>` refuses silent overwrite without `--overwrite`, and `--baseline prev.db --fail-on-chain HIGH` fails CI only on **new** facts using content-derived `CORR-*` anchors and root-normalized paths.

## GitHub Action (`action.yml`)

```yaml
- uses: h4-labs/casegraph@v0.14.0
  with:
    target: .
    playbook: supply-chain-ci
    policy: .casegraph.yml
    baseline: baseline/case.db
    fail-on-chain-severity: HIGH
```

Downloads the release binary, verifies `SHA256SUMS.txt`, runs `casegraph auto`, writes the Markdown report to `$GITHUB_STEP_SUMMARY`, uploads `casegraph-reports` artifacts (HTML, BloodHound OpenGraph, ATT&CK Navigator, STIX 2.1, Sigma v2, OCSF 1.3, SARIF 2.1.0), and gates the PR on correlated chains or new regressions.

## Installation

```bash
brew tap h4-labs/tap && brew install casegraph
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket && scoop install h4-labs/casegraph
go install github.com/h4-labs/casegraph/cmd/casegraph@v0.14.0
```

Prebuilt static binaries (`linux`, `darwin`, `windows`; `amd64`/`arm64`) with `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/h4-labs/casegraph/releases).

## Core Guarantees

1. **Anchored facts only:** SQLite `facts` enforces a foreign key to `skill_runs(id)`, non-empty `source_path`, non-empty `anchor_ref`, and a 64-char lowercase hex `evidence_sha256`. `casegraph verify` re-hashes every cited evidence file on disk.
2. **Zero raw secrets persisted:** `agentir`, `betterleaks`, `gitleaks`, `trivy-json`, `nuclei-jsonl`, and `velociraptor-jsonl` scrub credentials and normalize secret matches to canonical 12-hex SHA-256 `secret_fp` nodes; `yara` strips matched byte strings.
3. **Safe archive extraction & no shell interpolation:** `.zip`/`.tar.gz`/`.tgz` unpack rejects zip-slip, null bytes, drive-letter paths, symlinks, FIFOs, and size/file bombs (`2000` files, `32 MiB`/file, `256 MiB` total). CLI skills execute via `exec.CommandContext` with explicit argv slices.
4. **Deterministic diffs:** correlation anchors hash sorted fact content instead of SQLite row IDs, and archive extraction roots are stripped before persistence (including `skill_runs.args`).

## Supported Formats (24) & Interop Exports (10)

- **Auto-sniffed inputs (`casegraph sniff` / `casegraph auto`):** `sarif`, `zizmor`, `secretscan` (Betterleaks v2, Gitleaks v8), `trivy-json`, `grype-json` (Anchore Grype), `osv-json` (Google `osv-scanner`), `cyclonedx-json` (1.4–1.7), `spdx-json` (SPDX 2.2/2.3), `cloudtrail-json` (AWS CloudTrail `Records[]` & JSONL), `k8s-audit-jsonl` (Kubernetes `audit.k8s.io/v1` `EventList`, `Event`, and JSONL), `nuclei-jsonl` (ProjectDiscovery Nuclei), `velociraptor-jsonl` (artifact/hunt rows), `agentir-leakcheck`, `agentir-case` (`agentir collect` & `agentir reconcile`), `asar-census`, `bundletrace-json`, `mcp-diff` (`diff` & `audit`), `hayabusa` (`4.5.x`), `suricata-eve`, `zeek-jsonl`, `tshark-tsv`, `yara` (`-r -m -s`), `ocsf-jsonl` (`class_uid: 2004`), and `casegraph-jsonl`.
- **Curated playbooks (`casegraph playbooks`):** `supply-chain-ci`, `ai-agent-audit`, `dfir-host-net`, `electron-hardening`.
- **Auto-runnable offline skills (`15`, `casegraph skills list`):** `builtin-inventory`, `opengrep` (requires `OPENGREP_RULES`), `zizmor`, `trivy`, `grype`, `osv-scanner`, `syft`, `betterleaks`, `gitleaks`, `agentir-leakcheck`, `agenttap`, `asar-census`, `bundletrace`, `hayabusa` (requires `HAYABUSA_RULES_DIR`), and `tshark`. Active network scanners are excluded from `casegraph auto`.
- **Multi-tool correlation rules (`CORR-001..021`):** shared 12-hex `secret_fp`, deleted/WAL agent residue, CI flaw + secret (non-bridging), Electron fuse + runtime abuse, host + PCAP observable, MCP drift/audit + agent secret (`CORR-006`), SAST + secret on the same file, host/YARA + Suricata/Zeek SHA-256, Trivy vuln + CycloneDX SBOM, Suricata alert + Zeek/TShark domain or IP, CloudTrail tamper/IAM + network/exposure IP (`CORR-012`), Nuclei exposure + IDS/Zeek domain (`CORR-013`), OSV vuln + CycloneDX/SPDX/Trivy/Grype (`CORR-014`), two-layer Electron execution/origin fuse or signing gap + `app.asar` isolation/taint/`BT-IPC-003`/CVE (`CORR-015`), `bundletrace` CVE + OSV/Trivy/Grype/SBOM component (`CORR-016`), cookie-encryption fuse (`FUSE-005` / `BT-FUSE-006`) + `app.asar` isolation/CVE (`CORR-017`), Kubernetes audit event + network/cloud/host IP pivot (`CORR-018`), Anchore Grype vuln + CycloneDX/SPDX SBOM or cross-tool finding (`CORR-019`), workspace AI rules backdoor / Unicode smuggling + runtime MCP wire violation or reconciliation discrepancy (`CORR-020`), and MCP SSRF/IMDS config or drift + runtime wire SSRF / cloud / network / K8s telemetry (`CORR-021`).
- **Interop exports:** BloodHound OpenGraph v8 (`opengraph`), ATT&CK Navigator Layer v4.5 (`navigator`), deterministic UUIDv5 STIX 2.1 (`stix`), deterministic UUIDv5 Sigma v2 (`sigma`, skipping RFC1918/loopback IPs and generic OS/interpreter binaries), OCSF 1.3 (`ocsf`), SARIF 2.1.0 (`sarif`), zero-JS inline-SVG HTML report with kill-chain phase bar, blind spots, 138px SVG nodes, and `@media print` light-theme executive PDF CSS (`html`), `md`, `dot`, and `json`.
- **Loopback web console (`127.0.0.1:8477`):** defaults to **Attack Chains** with collapse KPIs, score breakdowns, choke-point ranking, temporal session clusters & blind-spot warnings, topological `Entities` DAG with hover neighbor highlighting, and client-side blast-radius `trace` with SPL/KQL/Zeek hunt queries.

## Verification & Fuzzing

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -run='^$' -fuzz=FuzzAdapters -fuzztime=5s ./internal/adapters
go test -run='^$' -fuzz=FuzzSniff -fuzztime=4s ./internal/sniff
go test -run='^$' -fuzz=FuzzSafeJoin -fuzztime=4s ./internal/archive
go test -run='^$' -fuzz=FuzzPolicyLoadAndApply -fuzztime=4s ./internal/policy
go test -run='^$' -fuzz=FuzzParseTimestamp -fuzztime=4s ./internal/timeline
```

- Measured on `main` (`go test -race -cover ./...`): **`redact` 94.5%, `trace` 94.9%, `correlate` 93.6%, `diff` 89.2%, `chains` 89.0%, `export` 87.7%, `attack` 85.9%, `sniff` 84.5%, `timeline` 83.9%, `adapters` 82.1%, `fleet` 81.4%, `archive` 76.9%, `policy` 75.0%, `planner` 74.7%, `store` 67.7%, `web` 65.5%, `skill` 63.5%**.

## Limitations

- Tested live against `opengrep 2.1.0` (`OPENGREP_RULES` auto-run), `zizmor 1.33.1`, `betterleaks 2.0.3`, `yara 4.6.0`, `tshark 4.6.10`, `agentir 0.10.0`, `agenttap 0.9.0`, `mcp-diff 0.5.0`, `asar-census 0.3.0`, and `hayabusa v4.5.2` (with `hayabusa-rules` over `83` public `EVTX-ATTACK-SAMPLES` files). `trivy`, `osv-scanner`, and `syft` skill specs are validated structurally here; `suricata-eve`, `zeek-jsonl`, `trivy-json`, `osv-json`, `cyclonedx-json`, `cloudtrail-json`, `nuclei-jsonl`, `velociraptor-jsonl`, `gitleaks`, `mcp-diff`, and `ocsf-jsonl` are validated against schema-accurate fixtures and fuzzing rather than live daemons here.
- `hayabusa` auto-execution requires `HAYABUSA_RULES_DIR` pointing at `hayabusa-rules/hayabusa`; `opengrep` auto-execution requires `OPENGREP_RULES` pointing at local rule YAML files.
- The embedded web console is read-only with no authentication (binds to `127.0.0.1` and rejects foreign `Host` headers). Do not expose it directly on untrusted networks.

## License

MIT — see [LICENSE](LICENSE).
