# Contributing

Focused pull requests are welcome.

## Checks

```bash
gofmt -l .
go vet ./...
go test -race -cover ./...
CGO_ENABLED=0 go build ./cmd/casegraph
./casegraph skills validate
```

## Adding a Skill

Drop a YAML file in `skills/` using one of the supported parsers (including the open `casegraph-jsonl` contract described in [docs/SKILL_SPEC.md](docs/SKILL_SPEC.md)). Non-builtin skills must reference bare executable names only (no path separators), use allowed placeholders (`{{target}}`, `{{tmp_out}}`, `{{case_dir}}`), and avoid writing raw secrets to the store.

Include unit tests using synthetic fixtures only. Never commit real credentials, proprietary binaries, or active lab artifacts.
