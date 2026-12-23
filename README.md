# casegraph

`casegraph` is a single-binary, pure-Go (`CGO_ENABLED=0`) local workbench for DFIR triage and offline security audits. It stores two linked graphs in one SQLite WAL database (`modernc.org/sqlite`), composes existing CLI tools through open YAML skill specs without Docker or PostgreSQL, and serves an embedded loopback web console (`go:embed`, zero CDN).

## What It Solves

Running `agentir`, `asar-census`, `betterleaks`, `gitleaks`, `zizmor`, `hayabusa`, and `tshark` separately leaves disconnected JSON/TSV files with no shared entity view, no evidence integrity tracking, and inconsistent secret redaction. `casegraph` runs those binaries directly via `exec.CommandContext` (no shell), normalizes their output into linked graphs, and enforces two invariants in SQLite:

1. **Anchored facts only:** `facts` enforces a foreign key to `skill_runs(id)`, non-empty `source_path`, non-empty `anchor_ref` (such as `line:10-10:audit:template-injection`, `frame:1`, or `offset:0x4:FUSE-004`), and a 64-character lowercase hex `evidence_sha256`. Unanchored claims cannot be inserted.
2. **Zero raw secrets persisted:** Secret-bearing adapters (`agentir-leakcheck`, `secretscan` for Betterleaks v2 and Gitleaks v8) store 16-hex SHA-256 fingerprint nodes (`secret_fp`), drop raw credential fields (`secret`, `match`, `raw`, `token`, `password`), and scrub strings through `internal/redact`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SKILL_SPEC.md](docs/SKILL_SPEC.md).

## Installation

Download a static binary (`linux`, `darwin`, `windows`; `amd64`/`arm64`) and verify against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/h4-labs/casegraph/releases), or build from source:

```bash
CGO_ENABLED=0 go build -trimpath -o casegraph ./cmd/casegraph
```

## Quick Start

```bash
casegraph skills list
casegraph init --db case.db --name demo --target /path/to/evidence
casegraph run --db case.db --skill all
casegraph status --db case.db
casegraph verify --db case.db
casegraph plan --db case.db
casegraph export --db case.db --format sarif --out case.sarif.json
casegraph serve --db case.db --addr 127.0.0.1:8477
```

## Example Output (Synthetic Fixture)

Linux run with `agentir 0.8.0`, `asar-census`, and `tshark 4.6.10` on `PATH` (missing tools report `UNAVAILABLE`, unmatched artifact types report `SKIPPED`):

```text
Initialized case "synth-case" (id=1) -> /tmp/tmp.r2vot9HyOs/case
[FINDINGS   ] builtin-inventory    evidence=4 nodes=10 edges=6 facts=2
[FINDINGS   ] agentir-leakcheck    nodes=3 edges=2 facts=1
[FINDINGS   ] asar-census          nodes=9 edges=1 facts=7
[UNAVAILABLE] betterleaks          binary not found (betterleaks); Install from https://github.com/betterleaks/betterleaks/releases
[UNAVAILABLE] gitleaks             binary not found (gitleaks); Install from https://github.com/gitleaks/gitleaks/releases
[SKIPPED]     hayabusa             no matching [.evtx] artifacts discovered in case inventory
[FINDINGS   ] tshark               nodes=4 edges=2 facts=1
[UNAVAILABLE] zizmor               binary not found (zizmor); Install from https://github.com/zizmorcore/zizmor/releases
Case: synth-case (target: /tmp/tmp.r2vot9HyOs/case)
Evidence files: 4 | Entities: 16 | Edges: 11 | Skill runs: 8 | Anchored facts: 11
Facts by severity: map[CRITICAL:2 HIGH:4 INFO:3 MEDIUM:2]
Runs by status:    map[FINDINGS:4 SKIPPED:1 UNAVAILABLE:3]
Verified 4 file(s): 4 OK, 0 mismatch/missing
```

Windows run with `zizmor 1.33.1` and `betterleaks 2.0.3` on `PATH`:

```text
[FINDINGS   ] builtin-inventory    evidence=2 nodes=5 edges=3 facts=1
[FINDINGS   ] zizmor               nodes=10 edges=0 facts=5
[FINDINGS   ] betterleaks          nodes=2 edges=1 facts=1
```

## Built-in & Embedded YAML Skills

| Skill ID | Parser | External Tool |
|---|---|---|
| `builtin-inventory` | `builtin-inventory` | None (pure Go SHA-256 + magic header indexer) |
| `agentir-leakcheck` | `agentir-leakcheck` | `agentir` (`>= 0.8.0`) |
| `asar-census` | `asar-census` | `asar-census` (`>= 0.2.x`) |
| `betterleaks` | `secretscan` | `betterleaks` (`2.0.x`, `--redact` enabled) |
| `gitleaks` | `secretscan` | `gitleaks` (`8.x`) |
| `zizmor` | `zizmor` | `zizmor` (`1.33.x`, `--offline`) |
| `hayabusa` | `hayabusa` | `hayabusa` (`4.5.x`, `dfir-timeline -t jsonl`) |
| `tshark` | `tshark-tsv` | `tshark` (`4.6.x`) |

Custom tools can be added via YAML files using `--skills-dir` and the open `casegraph-jsonl` format (`docs/SKILL_SPEC.md`).

## Optional Local LLM Planner

By default `casegraph plan` is deterministic and uses zero LLM calls. Passing `--llm-url http://127.0.0.1:8080/v1 --llm-model fast-9b` queries an OpenAI-compatible local endpoint to rank next skills; unknown skill IDs are rejected, and the planner cannot persist facts directly.

## Verification & Fuzzing

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
go test -run='^$' -fuzz=FuzzParseSpec -fuzztime=4s ./internal/skill
go test -run='^$' -fuzz=FuzzAdapters -fuzztime=4s ./internal/adapters
```

Local run results: `store` 74.2%, `adapters` 80.4%, `export` 84.7%, `planner` 74.7%, `redact` 75.0%, `skill` 62.8%, `web` 64.1% statement coverage; `FuzzParseSpec` 319,260 execs and `FuzzAdapters` 568,013 execs with zero crashes.

## Limitations

- Tested live against `agentir 0.8.0`, `asar-census`, `tshark 4.6.10`, `zizmor 1.33.1`, and `betterleaks 2.0.3` on synthetic fixtures. `hayabusa` (`4.5.x`) and `gitleaks` (`8.x`) adapters are covered by unit tests and have not yet been executed against real EVTX datasets in this repo.
- The embedded web console is read-only and has no authentication; it binds to `127.0.0.1` by default and rejects foreign `Host` headers. Do not expose it directly on untrusted networks.
- `builtin-inventory` skips symlinks, directories named `.git`/`node_modules`/`__pycache__`/`.venv`/`venv`, files larger than 256 MiB, and stops after 5,000 files.
- `tshark` extraction summarizes up to 500 unique IP-pair flows per PCAP.
- `casegraph` does not execute or unpack untrusted binaries or archives; it delegates collection to the tools configured in `skills/*.yaml`.

## License

MIT — see [LICENSE](LICENSE).
