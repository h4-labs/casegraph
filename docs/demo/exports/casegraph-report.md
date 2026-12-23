# Case Report: demo-bundle

- Target: `/tmp/cg_wb_in`
- Entities: 54 nodes, 37 edges
- Evidence files hashed: 16
- Skill runs: 11
- Anchored facts: 31

## Skill Runs

| ID | Skill | Status | Exit | Stdout SHA-256 |
|---:|---|---|---:|---|
| 1 | `builtin-inventory` | FINDINGS | 0 | `a506ddfd2109` |
| 2 | `cyclonedx-json` | FINDINGS | 0 | `8cad91bb3de4` |
| 3 | `zizmor` | FINDINGS | 0 | `11be815d9041` |
| 4 | `suricata-eve` | FINDINGS | 0 | `1da4f05575b7` |
| 5 | `secretscan` | FINDINGS | 0 | `35cb296bf433` |
| 6 | `zeek-jsonl` | FINDINGS | 0 | `dc4f8d4b400a` |
| 7 | `sarif` | FINDINGS | 0 | `b4b570576715` |
| 8 | `trivy-json` | FINDINGS | 0 | `83d645fbebe0` |
| 9 | `yara` | FINDINGS | 0 | `e2cb314c4868` |
| 10 | `hayabusa` | FINDINGS | 0 | `ae91d9d1f112` |
| 11 | `correlate` | FINDINGS | 0 | `ebb64c4ed0e0` |

## Anchored Facts

| Severity | Rule | ATT&CK | Title | Source | Anchor | SHA-256 |
|---|---|---|---|---|---|---|
| CRITICAL | `SBOM-VULN-CVE-2026-4242` | `T1195.002, T1190` | SBOM vulnerability CVE-2026-4242 | `/tmp/cg_wb_in/bom_drop.whatever` | `sbom:vuln:CVE-2026-4242` | `8cad91bb3de4` |
| CRITICAL | `TRIVY-CVE-2026-4242` | `T1195.002, T1190` | Synthetic route bypass | `package-lock.json` | `trivy:vuln:CVE-2026-4242:hono@4.0.0` | `83d645fbebe0` |
| CRITICAL | `CORR-001` | `T1552.001` | Cross-store secret persistence across multiple collectors (secret_fp:d04bdcb45583) | `/tmp/cg_wb_in/app.js` | `corr:CORR-001:entity=secret_fp:d04bdcb45583:facts=[13,18]` | `ebb64c4ed0e0` |
| CRITICAL | `CORR-008` | `T1071.001` | Host alert shares file hash with IDS or network telemetry (ebb64c4ed0e0) | `/tmp/cg_wb_in/app.js` | `corr:CORR-008:entity=hash:5:facts=[12,15,19]` | `ebb64c4ed0e0` |
| HIGH | `ZIZMOR-TEMPLATE-INJECTION` | `T1195.002, T1059` | template-injection: code injection via template expansion | `/tmp/cg_wb_in/.github/workflows/ci.yml` | `line:7-7:audit:template-injection` | `3b451b5603d0` |
| HIGH | `SURICATA-ALERT-2099001` | `T1071.001` | ET MALWARE Synthetic Beacon | `/tmp/cg_wb_in/ids_stream.log` | `eve:alert:line:1:flow:424242` | `1da4f05575b7` |
| HIGH | `SECRET-GITHUB-PAT` | `T1552.001` | Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure. (fp:d04bdcb45583) | `/tmp/cg_wb_in/app.js` | `line:1:rule:github-pat` | `ebb64c4ed0e0` |
| HIGH | `SARIF-OPENGREP-TMP.CG_WB_IN.RULES.JS-DANGEROUS-EVAL` | `-` | Opengrep Finding: tmp.cg_wb_in.rules.js-dangerous-eval | `/tmp/cg_wb_in/app.js` | `line:3-3:rule:tmp.cg_wb_in.rules.js-dangerous-eval` | `ebb64c4ed0e0` |
| HIGH | `TRIVY-SECRET-GITHUB-PAT` | `T1552.001` | GitHub PAT (fp:d04bdcb45583) | `package-lock.json` | `line:1:trivy-secret:github-pat` | `83d645fbebe0` |
| HIGH | `YARA-DANGEROUSEVALJS` | `-` | DangerousEvalJS: Contains dynamic eval() sink | `/tmp/cg_wb_in/app.js` | `offset:0x60:$s:rule:DangerousEvalJS` | `ebb64c4ed0e0` |
| HIGH | `HAYABUSA-F481A1F3-969E-4187-B3A5-B47C272BFEBD` | `T1070.001` | Important Log File Cleared | `/tmp/cg_wb_in/evtx/DE_104_system_log_cleared.evtx` | `channel:Sys:eid:104:record:27736` | `5579cdca073e` |
| HIGH | `HAYABUSA-C2F690AC-53F8-4745-8CFE-7127DDA28C74` | `T1070.001` | Log Cleared | `/tmp/cg_wb_in/evtx/DE_1102_security_log_cleared.evtx` | `channel:Sec:eid:1102:record:452811` | `a0615707b547` |
| HIGH | `HAYABUSA-D5E4FB89-B027-43BF-BD3A-2E7F74F105AC` | `-` | Proc Exec (Sysmon Alert) | `/tmp/cg_wb_in/evtx/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | `channel:Sysmon:eid:1:record:20012` | `329b2a8c70d4` |
| HIGH | `CORR-003` | `T1195.002, T1552.001` | CI supply-chain exposure amplified by reachable credential fingerprints | `/tmp/cg_wb_in/.github/workflows/ci.yml` | `corr:CORR-003:facts=[9,10,13]` | `3b451b5603d0` |
| HIGH | `CORR-007` | `T1195.002, T1552.001` | SAST or SCA finding in the same file as an exposed credential or workflow (app.js) | `/tmp/cg_wb_in/app.js` | `corr:CORR-007:entity=file:4:facts=[13,16]` | `ebb64c4ed0e0` |
| HIGH | `CORR-009` | `T1195.002, T1190` | Vulnerable package confirmed in SBOM dependency graph (hono@4.0.0) | `/tmp/cg_wb_in/bom_drop.whatever` | `corr:CORR-009:entity=package:35:facts=[7,8,17]` | `8cad91bb3de4` |
| HIGH | `CORR-010` | `T1071.004, T1071.001` | Suricata alert matches Zeek or TShark domain telemetry (beacon.example) | `/tmp/cg_wb_in/ids_stream.log` | `corr:CORR-010:entity=domain:41:facts=[11,14]` | `1da4f05575b7` |
| HIGH | `CORR-011` | `T1071.001` | Suricata alert matches Zeek or TShark IP telemetry (10.0.0.5) | `/tmp/cg_wb_in/ids_stream.log` | `corr:CORR-011:entity=ip:39:facts=[11,14,15]` | `1da4f05575b7` |
| HIGH | `CORR-011` | `T1071.001` | Suricata alert matches Zeek or TShark IP telemetry (203.0.113.42) | `/tmp/cg_wb_in/ids_stream.log` | `corr:CORR-011:entity=ip:40:facts=[11,14,15]` | `1da4f05575b7` |
| MEDIUM | `ZIZMOR-EXCESSIVE-PERMISSIONS` | `T1195.002` | excessive-permissions: overly broad permissions | `/tmp/cg_wb_in/.github/workflows/ci.yml` | `line:4-8:audit:excessive-permissions` | `3b451b5603d0` |
| MEDIUM | `HAYABUSA-3AC6BF98-E71D-4397-8B44-B8A80D8FB058` | `-` | Proc Injection | `/tmp/cg_wb_in/evtx/apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx` | `channel:Sysmon:eid:8:record:4865` | `a623b11315ea` |
| INFO | `INV-WORKFLOW` | `-` | GitHub Actions workflow detected | `/tmp/cg_wb_in/.github/workflows/ci.yml` | `file:header` | `3b451b5603d0` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `/tmp/cg_wb_in/evtx/DE_104_system_log_cleared.evtx` | `magic:evtx` | `5579cdca073e` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `/tmp/cg_wb_in/evtx/DE_1102_security_log_cleared.evtx` | `magic:evtx` | `a0615707b547` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `/tmp/cg_wb_in/evtx/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | `magic:evtx` | `329b2a8c70d4` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `/tmp/cg_wb_in/evtx/apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx` | `magic:evtx` | `a623b11315ea` |
| INFO | `SBOM-COMP` | `-` | SBOM component demo-app@1.0.0 | `/tmp/cg_wb_in/bom_drop.whatever` | `sbom:component:pkg:npm/demo-app@1.0.0` | `8cad91bb3de4` |
| INFO | `SBOM-COMP` | `-` | SBOM component hono@4.0.0 | `/tmp/cg_wb_in/bom_drop.whatever` | `sbom:component:pkg:npm/hono@4.0.0` | `8cad91bb3de4` |
| INFO | `SURICATA-FILEINFO` | `-` | Suricata observed file app.js | `/tmp/cg_wb_in/ids_stream.log` | `eve:fileinfo:line:2:flow:424243` | `1da4f05575b7` |
| INFO | `ZEEK-DNS` | `-` | Zeek DNS query beacon.example | `/tmp/cg_wb_in/net_meta.ndjson` | `zeek:dns:CZ1` | `dc4f8d4b400a` |
| INFO | `ZEEK-FILES` | `-` | Zeek file hash ebb64c4ed0e0 | `/tmp/cg_wb_in/net_meta.ndjson` | `zeek:files:FZ1` | `dc4f8d4b400a` |
