# Open YAML Skill Specification

`casegraph` embeds default skills from `skills/*.yaml` and overlays custom specs supplied with `--skills-dir <dir>`.

## Fields

| Field | Required | Description |
|---|---|---|
| `id` | yes | Lowercase identifier (`a-z`, `0-9`, `-`, `_`). |
| `name` | yes | Human-readable tool name. |
| `version` | no | Tested upstream tool version label. |
| `description` | no | Short summary shown by `casegraph skills list` and the UI. |
| `hypothesis` | no | Exact title of the Investigation Graph hypothesis this skill supports. |
| `category` | no | Grouping tag (`inventory`, `secrets`, `dfir-agents`, `ci-supply-chain`, etc.). |
| `builtin` | no | `true` only for built-in Go collectors. |
| `binaries` | yes* | List of bare executable names searched on `PATH` (no `/` or `\` allowed). |
| `extra_search_dirs` | no | Optional additional directories to search after `PATH`. |
| `args` | no | Explicit argv slice (never executed through a shell). Allowed placeholders: `{{target}}`, `{{tmp_out}}`, `{{case_dir}}`. |
| `parser` | yes | Built-in parser ID: `builtin-inventory`, `agentir-leakcheck`, `asar-census`, `secretscan`, `zizmor`, `hayabusa`, `tshark-tsv`, or `casegraph-jsonl`. |
| `output_mode` | no | `stdout` (default) or `file` (requires `{{tmp_out}}` in `args`). |
| `output_ext` | no | Temp file suffix when `output_mode: file` (e.g., `.json`, `.jsonl`). |
| `ok_exit_codes` | no | Exit codes treated as valid runs (default: `[0]`). |
| `timeout_seconds` | no | Hard execution timeout, `1..3600` (default: `120`). |
| `target_types` | no | Hint list (`dir`, `file`, `pcap`, `evtx`). |
| `file_exts` | no | Optional extension filter used when selecting an artifact inside a case directory (e.g., `[".pcap", ".pcapng"]`). |
| `install_hint` | no | Shown when the executable is absent (`UNAVAILABLE`). |

Unknown YAML fields are rejected by `yaml.Decoder.KnownFields(true)`.

## Custom Tools via `casegraph-jsonl`

Any external tool or wrapper script that outputs one JSON object per line can integrate without modifying Go code:

```json
{"type":"node","kind":"domain","key":"c2.example","label":"c2.example"}
{"type":"edge","src_kind":"file","src_key":"/path/to/log","rel":"references","dst_kind":"domain","dst_key":"c2.example","evidence_ref":"line:42"}
{"type":"fact","rule_id":"CUSTOM-001","severity":"MEDIUM","title":"Observed indicator","source_path":"/path/to/log","anchor_ref":"line:42","detail":"short note"}
```

If `sha256` is omitted on a `fact`, `casegraph` resolves the real SHA-256 of `source_path` from the case evidence table or streams the file on disk (falling back to the collector output's SHA-256).

Validate any custom skill directory before running:

```bash
casegraph skills validate --skills-dir ./my-skills
```
