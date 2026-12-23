# `casegraph auto` End-to-End Benchmark (`v0.5.0`, December 2026)

Single-command verification of `casegraph auto` over scrambled filenames, combining live CLI outputs, four public `sbousseaden/EVTX-ATTACK-SAMPLES` logs analyzed automatically via `hayabusa v4.5.2`, and schema-accurate network/SBOM fixtures.

## Command

```bash
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa \
  casegraph auto /path/to/bundle --out-dir /path/to/out --name demo-bundle --fail-on-chain CRITICAL
```

Exit code: `1` (expected — `CHAIN-01` is `CRITICAL` and correlated across multiple collectors).

## Content-Sniff Auto-Detection Results

| File (deliberately mismatched extension) | Detected Format | Parser | Facts |
|---|---|---|---|
| `bom_drop.whatever` | `cyclonedx-json` | `cyclonedx-json` | `3` |
| `ci_drop.txt` | `zizmor-json` | `zizmor` | `2` |
| `ids_stream.log` | `suricata-eve` | `suricata-eve` | `2` |
| `leaks_drop.json` | `betterleaks-v2` | `secretscan` | `1` |
| `net_meta.ndjson` | `zeek-jsonl` | `zeek-jsonl` | `2` |
| `sast_drop.dat` | `sarif-2.1.0` | `sarif` | `1` |
| `sca_drop.bin` | `trivy-json` | `trivy-json` | `2` |
| `yr_hits.log` | `yara-text` | `yara` | `1` |
| `evtx/*.evtx` (4 real public logs, auto-run) | `hayabusa-jsonl` | `hayabusa` | `4` |

*(Executed live: `opengrep 2.1.0`, `zizmor.exe 1.33.1`, `betterleaks.exe 2.0.3`, `yara 4.6.0`, `hayabusa v4.5.2` + `hayabusa-rules`. Imported as schema fixtures: `suricata-eve`, `zeek-jsonl`, `trivy-json`, `cyclonedx-json`.)*

## Measured Alert Collapse & Interop Verification

- Correlations fired: `8` matched across `11` rules
- Verdict: **`31 raw fact(s) -> 4 attack chain(s) (87% collapsed | 1 correlated | max=CRITICAL)`**
- Top choke points: `app.js` (`7/7` high/crit facts across `sarif`, `secretscan`, `yara`) and `secret_fp:d04bdcb45583` (`5/5` high/crit facts across `secretscan`, `trivy-json`)
- Generated bundle (`10` files, `460 KiB` total):
  - `bloodhound-opengraph.json` (`55 KiB`): `75` nodes, `102` edges (`metadata={"source_kind":"Casegraph"}`, zero colons in IDs, zero dangling edges)
  - `attack-navigator.json` (`3.8 KiB`): Layer `4.5`, `enterprise-attack`, `7` techniques
  - `case.stix.json` (`90 KiB`): `174` deterministic UUIDv5 STIX 2.1 objects, zero dangling refs
  - `report.html` (`36 KiB`, copied to `docs/demo/index.html`): inline pure-SVG attack-chain diagrams, zero JS/CDN, CSP `default-src 'none'`
  - `case.ocsf.jsonl` (`34 KiB`), `case.sarif.json` (`33 KiB`), `case.dot` (`7.7 KiB`), `casegraph-report.md` (`6.7 KiB`), `summary.json` (`53 KiB`), `case.db` (`128 KiB`)
- Raw synthetic credential matches across all files including `case.db`: `0`

## Defects Caught During Verification

1. Go's `flag.FlagSet.Parse` stopped at the first positional argument, ignoring `--out-dir` and `--fail-on-chain` when placed after `<target>`. Fixed with `reorderAutoArgs` in `cmd/casegraph/auto.go` (+ unit test in `auto_test.go`).
2. `internal/trace` matched `kind:key` and bare `label`, missing `kind:label` clicks from SVG chain cards. Fixed in `internal/trace/trace.go`.
3. Corrected the SVG connector `<line>` coordinates in `internal/export/html.go` so causal arrows span `x - 20` to `x - 1`.
