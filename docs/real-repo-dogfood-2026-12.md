# Real-Repository Dogfood Audit (`h4-labs/agenttap`, December 2026)

Zero-synthetic-fixture run of `casegraph auto --playbook supply-chain-ci` against a live shallow clone of [`h4-labs/agenttap`](https://github.com/h4-labs/agenttap) (`763.28 KiB` scanned).

## Commands

```bash
git clone --depth 1 https://github.com/h4-labs/agenttap.git agenttap
zizmor --offline --format json agenttap > in/zizmor.json || true
betterleaks auto agenttap -o in/betterleaks.json --redact --no-banner --silent --exit-code 0
casegraph auto in --playbook supply-chain-ci --out-dir out --name agenttap-real-audit --run-tools=false
```

## Measured Output

- `betterleaks.json` (`auto-sniff`: `secretscan`): `18` nodes, `7` edges, `9` facts (344 ms scan)
- `zizmor.json` (`auto-sniff`: `zizmor`): `26` nodes, `3` edges, `13` facts
- Correlations fired: `1` (`CORR-003`: CI workflow exposure paired with reachable credential fingerprints)
- Verdict: **`25 raw fact(s) -> 2 attack chain(s) (92% collapsed | 1 correlated | max=HIGH)`**
- Top choke points:
  1. `.github/workflows/ci.yml` (`file` & `workflow`): `4/8` high/crit facts (`zizmor`)
  2. `.github/workflows/release.yml` (`file` & `workflow`): `4/5` high/crit facts (`zizmor`)
  3. `bench/cve-corpus/corpus_test.go`: `3/3` high/crit facts (`secretscan`)

## Triage Interpretation (Honest Signal Check)

- The 13 `zizmor` findings are **real CI hardening gaps** (unpinned action references like `actions/checkout@v4` in `ci.yml`, `release.yml`, and `action.yml`).
- The 9 `betterleaks` findings are **intentional synthetic test-fixture patterns** inside `bench/cve-corpus/corpus_test.go`, `cmd/agenttap/demo.go`, and `internal/guard/redteam_test.go` — none are live credentials, and `casegraph` persisted only 12-hex SHA-256 `secret_fp` fingerprints.
- Collapsing 25 raw findings into 2 chains highlights the single actionable remediation immediately (pin SHA refs in CI/release workflows) while separating `action.yml` (`CHAIN-02`).
