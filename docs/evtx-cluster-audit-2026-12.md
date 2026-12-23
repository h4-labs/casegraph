# Honest Per-Temporal-Cluster Audit on `EVTX-ATTACK-SAMPLES` (`2026-12-23`)

Reproducible audit measuring **naive global alert collapse** vs **temporal-cluster-scoped collapse** (6-hour gap threshold) across the full public [`sbousseaden/EVTX-ATTACK-SAMPLES`](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) repository (`311` files, scanned offline with `hayabusa v4.5.2` + `tshark`).

Raw data: [`evtx_cluster_metrics_2026-12-23.json`](evtx_cluster_metrics_2026-12-23.json).

## Reproduce

```bash
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa \
  casegraph auto /path/to/EVTX-ATTACK-SAMPLES --out-dir evtx_out --name evtx-attack-samples
python3 scripts/evtx_cluster_metrics.py \
  --db evtx_out/case.db \
  --summary evtx_out/summary.json \
  --gap-hours 6 \
  --json-out docs/evtx_cluster_metrics_2026-12-23.json
```

## Summary Metrics

| Metric | Value | Note |
|---|---:|---|
| Files inventoried | `311` | Full `EVTX-ATTACK-SAMPLES` checkout (`hayabusa` + `tshark`) |
| Total facts | `647` | `368` timestamped (`dated`), `279` undated (`INV-*` / no timestamp) |
| Naive global collapse | `647 -> 2` (**`99%`**) | **Overstates collapse** — bridges unrelated 2019–2022 captures |
| Over-merged chains (`>1` cluster) | **`1`** (`CHAIN-01`) | Merges **`79`** disjoint 6-hour clusters (`2019-01-20` → `2022-02-16`) |
| Temporal clusters (`gap > 6h`) | `81` | Dated facts split into separate sessions |
| Cluster-scoped dated collapse | `368 -> 81` (**`78.0%`**) | Honest collapse when disjoint sessions are not fused |

## Why `CHAIN-01` Over-Merged

Choke-point analysis immediately reveals the shared bridge nodes responsible for fusing unrelated public lab captures across 3 years:

1. `MSEDGEWIN10` (`host`, `bridge=222`)
2. `IEWIN7` (`host`, `bridge=197`)
3. `powershell.exe` (`process`, `bridge=131`)
4. `notepad.exe` (`process`, `bridge=106`)
5. `MSEDGEWIN10\IEUser` (`user`, `bridge=86`)

In a single-host real-world IR case covering one incident window, connecting facts via host and process makes sense. Across a multi-year corpus of lab samples sharing the same Microsoft Edge / Win7 VM names and generic OS binaries (`powershell.exe`, `notepad.exe`), **entity-only union-find without a time-window gate over-merges separate incidents**.

## Representative Within-Cluster Collapse (Largest Sessions)

| Cluster | Start (UTC) | Span | Facts | Rules | Sources | Collapse |
|---|---|---:|---:|---:|---:|---:|
| `C-20` | `2019-05-18T17:16:16Z` | `2,060 s` | `83` | `2` | `2` | `98.8%` |
| `C-33` | `2019-07-19T14:44:08Z` | `1,620 s` | `42` | `6` | `1` | `97.6%` |
| `C-54` | `2020-06-06T06:36:39Z` | `11 s` | `22` | `1` | `1` | `95.5%` |
| `C-65` | `2020-09-04T09:28:22Z` | `5,634 s` | `17` | `2` | `1` | `94.1%` |
| `C-11` | `2019-04-18T16:55:51Z` | `432 s` | `14` | `5` | `1` | `92.9%` |
| `C-74` | `2020-10-20T11:50:54Z` | `2 s` | `11` | `3` | `1` | `90.9%` |
| `C-12` | `2019-04-27T15:57:53Z` | `12,602 s` | `10` | `4` | `4` | `90.0%` |
| `C-36` | `2019-08-03T09:46:48Z` | `8,485 s` | `10` | `4` | `6` | `90.0%` |

*(44 of the 81 clusters contain a single fact, so within-cluster collapse is `0.0%` for those.)*

## Actionable Implication

Do not report the naive `647 -> 2 (99%)` headline without time-window context. The next architectural improvement for `casegraph` is scoping `chains.Analyze` edges by a configurable temporal window (plus denylisting generic OS interpreter `process` nodes such as `powershell.exe` / `notepad.exe` from acting as cross-incident bridges).
