# EVTX-ATTACK-SAMPLES Benchmark (`hayabusa v4.5.2`, December 2026)

Reproducible read-only run of `casegraph v0.3.0` composing `hayabusa v4.5.2` against `Yamato-Security/hayabusa-rules` (5,102 files checked out shallowly) and six public Windows event logs from `sbousseaden/EVTX-ATTACK-SAMPLES`. No Windows binaries or samples were executed.

## Sample Checksums (SHA-256)

| File | SHA-256 |
|---|---|
| `4794_DSRM_password_change_t1098.evtx` | `6858de83024b72dff54d75b882103f760eaa85847831578abab78ab5c7f62061` |
| `ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx` | `f09f993909deb7acdae4c4f6f48e5a8447487e89437873fd8e653436a3dce36c` |
| `Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` | `328ec1b4b6c531af991a2de2221900ec93db1853f7446f61c7e3c9bf9bf052e3` |
| `Exec_via_cpl_Application_Experience_EventID_17_ControlPanelApplet.evtx` | `435da66e3edbb223208cdd31f2aff37ffb3037b091d728fa427d5067022fcc92` |
| `Sysmon_Exec_CompiledHTML.evtx` | `c139f6920de2f2712137589196ab733d2566cd211e4f8dca62fd7f35a88fb21e` |
| `Sysmon_meterpreter_ReflectivePEInjection_to_notepad_.evtx` | `872e959cb691d3e3d3a48068c02c7fb579c2d818a007fbd2831f6616bb8c7082` |

## Reproduction Commands

```bash
casegraph init --db evtx_case.db --name evtx-attack-samples --target /path/to/evtx-samples
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa casegraph run --db evtx_case.db --skill builtin-inventory --auto-correlate=false
HAYABUSA_RULES_DIR=/path/to/hayabusa-rules/hayabusa casegraph run --db evtx_case.db --skill hayabusa --auto-correlate=true
casegraph verify --db evtx_case.db
casegraph export --db evtx_case.db --format html --out report.html
casegraph export --db evtx_case.db --format ocsf --out report.ocsf.jsonl
casegraph export --db evtx_case.db --format sarif --out report.sarif.json
```

## Measured Output

- Hayabusa runtime: `0.140s` (`-p verbose -m medium -w -q -Q -C -U -t jsonl`)
- Evidence files verified: `6 OK, 0 mismatch/missing`
- Graph totals: `31` entities (`host`, `user`, `process`, `hash`, `event`, `file`), `15` directed edges, `17` anchored facts (`2 HIGH`, `9 MEDIUM`, `6 INFO`)
- Exports generated: `report.html` (11 KiB, zero external assets), `report.ocsf.jsonl` (17 lines, 21 KiB), `report.sarif.json` (17 KiB)

| Severity | Rule | ATT&CK | Title | Anchor | SHA-256 |
|---|---|---|---|---|---|
| HIGH | `HAYABUSA-C2F690AC-53F8-4745-8CFE-7127DDA28C74` | `T1070.001` | Log Cleared | `channel:Sec:eid:1102:record:198238040` | `f09f993909de` |
| HIGH | `HAYABUSA-8D1487F1-7664-4BDA-83B5-CB2F79491B6A` | `-` | Proc Exec (Non-Exe Filetype) | `channel:Sysmon:eid:1:record:10151` | `328ec1b4b6c5` |
| MEDIUM | `HAYABUSA-3AC6BF98-E71D-4397-8B44-B8A80D8FB058` | `-` | Proc Injection (9 events) | `channel:Sysmon:eid:8:record:8343..8351` | `872e959cb691` |

## Defects Caught by Running on Real EVTX Logs

1. Large integer `RecordID` values (such as `198238040`) were decoded as `float64` and printed in scientific notation (`1.9823804e+08`). Fixed with `formatScalarID` in `internal/adapters/hayabusa.go`.
2. Hayabusa UUID `RuleID` values were not prefixed with `HAYABUSA-`, which would have prevented `CORR-004` from matching them. Fixed by normalizing rule IDs with `HAYABUSA-`.
3. `internal/attack` matched the substring `command` inside `Description=ApacheBench command line utility` and falsely emitted `T1059`. Fixed by restricting that fallback to rule titles referencing script interpreters (`powershell`, `cmd.exe`, `wscript`, `cscript`, `mshta`) and preserving upstream `MitreTags` verbatim.
4. `Details` objects now extract `user`, `process`, parent/source `process`, and `SHA256=` `hash` entities with typed edges (`active_on`, `ran_process`, `interacted_with`, `has_sha256`).

## Scope Notes

- Three of the six sample files produced no alerts at `-m medium` under the default `hayabusa-rules` set (they appear only as `INV-EVTX` inventory facts).
- No cross-tool correlations fired in this EVTX-only case (`0/7`), as expected without accompanying PCAP, Electron, secret, or CI artifacts.
