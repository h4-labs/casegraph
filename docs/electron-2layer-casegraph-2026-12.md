# Two-Layer Electron Correlation via `casegraph v0.10.0` (`2026-12-26`)

End-to-end offline correlation combining [`asar-census`](https://github.com/h4-labs/asar-census) binary-layer fuse findings with [`bundletrace v0.5.0`](https://github.com/h4-labs/bundletrace) `app.asar` static analysis across 6 public Electron desktop apps using `casegraph v0.10.0` (`bundletrace-json` + `asar-census` adapters, `CORR-001..016`, and `casegraph fleet`).

## Inputs & Methodology

- Binaries: `casegraph v0.10.0` (`casegraph_0.10.0_linux_amd64`, SHA-256 `d748c7d603a3c56621bd41e813abed4a10048653454fa1f52625acc8befe65cb`) and `bundletrace v0.5.0` (`--release`, `oxc-0.164.0`).
- `bundletrace` layer: scanned each local `.app.asar` directly (`bundletrace scan <asar> --format json --log-level error`).
- `asar-census` layer: synthesized exact per-app JSON inputs directly from `asar-census/docs/electron_scorecard_2026-12-23.json` (`fuses`, `electronVersion`, and `ruleCounts`, zero invented findings). Tag skew of one patch version exists for `triliumnext/Trilium` (`v0.109.0` ASAR vs `v0.108.1` scorecard) and `CherryHQ/cherry-studio` (`v2.2.12` ASAR vs `v2.2.11` scorecard).
- Commands: `casegraph init`, `casegraph import --parser bundletrace-json --auto-correlate=false`, `casegraph import --parser asar-census --auto-correlate=true`, `casegraph chains --format json`, `casegraph status --format json`, and `casegraph fleet --format md`.

## Fleet Summary (`casegraph fleet`)

- Cases: `6`
- Total facts: `2,219`
- Attack chains: `10` (`2` correlated)
- Shared observables: `0`

| Repository | Electron | `asar-census` Tag | Total Facts | Nodes / Edges | Crit / High / Med / Low | Correlated Chains | `casegraph` ms |
|---|---|---|---:|---:|---:|---:|---:|
| `RocketChat/Rocket.Chat.Electron` | `43.9.2` | `4.20.0` | `564` | `994 / 456` | `7 / 12 / 20 / 525` | `1` (`CORR-015`, `CRITICAL`) | `822.9` |
| `mifi/lossless-cut` | `42.11.15` | `v3.70.2` | `138` | `641 / 518` | `2 / 4 / 15 / 117` | `1` (`CORR-015`, `CRITICAL`) | `666.3` |
| `CherryHQ/cherry-studio` | `45.8.2` | `v2.2.11` | `74` | `436 / 382` | `0 / 3 / 29 / 29` (`13` INFO) | `0` | `547.6` |
| `usebruno/bruno` | `43.8.4` | `v4.4.0` | `1,275` | `1,444 / 187` | `0 / 3 / 26 / 1,246` | `0` | `955.8` |
| `triliumnext/Trilium` | `45.4.1` | `v0.108.1` | `114` | `108 / 77` | `0 / 6 / 34 / 74` | `0` | `592.3` |
| `bitwarden/clients` | `45.4.1` | `desktop-v2026.11.2` | `54` | `98 / 87` | `0 / 0 / 41 / 13` | `0` | `581.1` |

## What `CORR-015` Actually Distinguished

- **`RocketChat/Rocket.Chat.Electron` (`CRITICAL` chain):** combines `FUSE-005` (`EnableCookieEncryption` disabled) / `FUSE-006` (`GrantFileProtocolExtraPrivileges` enabled) with `BT-ELECTRON-001/002` and `BT-CVE-001` (`package:pkg:npm/axios@1.6.0`).
- **`mifi/lossless-cut` (`CRITICAL` chain):** combines `FUSE-005` / `FUSE-006` (`file://` elevated privileges) with `BT-ELECTRON-001/002` (`contextIsolation: false`, `nodeIntegration: true` in `mainWindow`).
- **`triliumnext/Trilium` (`0` correlated):** contains `BT-TAINT-SHELL-001` and `6` high findings inside `app.asar`, yet passes the binary fuses checked by `CORR-015` (`ASAR-005`/`ASAR-007` only), so no cross-layer fuse+ASAR chain fired.
- **`CherryHQ/cherry-studio` & `usebruno/bruno` (`0` correlated):** both leave `RunAsNode=ENABLED` / `AsarIntegrity=DISABLED` (`FUSE-001..003,005..007`), yet returned `0` `BT-ELECTRON-`/`BT-TAINT-`/`BT-CVE-` hits inside `app.asar`.
- **`bitwarden/clients` (`0` correlated, `0` critical, `0` high):** clean at both layers aside from `FUSE-006` (`GrantFileProtocolExtraPrivileges`) and `BT-IPC-001` heuristic counts.

## Observed Limitations & Next Improvements

1. **Duplicate `electron_app` nodes (`2` per case):** `bundletrace-json` currently keys `electron_app` by the scanned ASAR path/basename, whereas `asar-census` keys by the repository name (`owner/repo`). Passing a shared canonical app key (`--app-key` or matching `asarPath`) will merge both layers onto one `electron_app` node in the graph view.
2. **Co-occurrence granularity on `CORR-015`:** `FUSE-005` (`EnableCookieEncryption` disabled) currently shares the same `FUSE-` prefix match as `FUSE-001` (`RunAsNode` enabled) and `FUSE-006` (`GrantFileProtocolExtraPrivileges`). Distinguishing cookie-encryption hardening from execution/origin fuses will sharpen severity ranking.
3. **Rule provenance:** `asar-census` findings here reflect aggregate `ruleCounts` from the published scorecard (and the driver mapped `FUSE-004`/`FUSE-005` to `HIGH` rather than `CRITICAL`/`MEDIUM`; `asar-census` itself emits `FUSE-001..003=HIGH`, `FUSE-004=CRITICAL`, `FUSE-005..006=MEDIUM`, `FUSE-007=LOW`). Raw live `asar-census scan` JSON remains preferred for incident triage.
