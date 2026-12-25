# Changelog

All notable changes to `casegraph` are documented here.

## [Unreleased]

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
