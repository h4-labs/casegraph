# Changelog

All notable changes to `casegraph` are documented here.

## [Unreleased]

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
