# Case Report: demo-bundle

- Target: `demo_clean.tar.gz`
- Entities: 54 nodes, 37 edges
- Evidence files hashed: 16
- Skill runs: 11
- Anchored facts: 31

## Skill Runs

| ID | Skill | Status | Exit | Stdout SHA-256 |
|---:|---|---|---:|---|
| 1 | `builtin-inventory` | FINDINGS | 0 | `90c9ce4be588` |
| 2 | `cyclonedx-json` | FINDINGS | 0 | `8cad91bb3de4` |
| 3 | `zizmor` | FINDINGS | 0 | `773e8335a452` |
| 4 | `suricata-eve` | FINDINGS | 0 | `1da4f05575b7` |
| 5 | `secretscan` | FINDINGS | 0 | `e5dc4260e6a8` |
| 6 | `zeek-jsonl` | FINDINGS | 0 | `dc4f8d4b400a` |
| 7 | `sarif` | FINDINGS | 0 | `a57bc138380e` |
| 8 | `trivy-json` | FINDINGS | 0 | `83d645fbebe0` |
| 9 | `yara` | FINDINGS | 0 | `8f6bed3d95e7` |
| 10 | `hayabusa` | FINDINGS | 0 | `789618710215` |
| 11 | `correlate` | FINDINGS | 0 | `ebb64c4ed0e0` |

## Anchored Facts

| Severity | Rule | ATT&CK | Title | Source | Anchor | SHA-256 |
|---|---|---|---|---|---|---|
| CRITICAL | `SBOM-VULN-CVE-2026-4242` | `T1195.002, T1190` | SBOM vulnerability CVE-2026-4242 | `bom_drop.whatever` | `sbom:vuln:CVE-2026-4242` | `8cad91bb3de4` |
| CRITICAL | `TRIVY-CVE-2026-4242` | `T1195.002, T1190` | Synthetic route bypass | `package-lock.json` | `trivy:vuln:CVE-2026-4242:hono@4.0.0` | `83d645fbebe0` |
| CRITICAL | `CORR-001` | `T1552.001` | Cross-store secret persistence across multiple collectors (secret_fp:d04bdcb45583) | `app.js` | `corr:CORR-001:entity=secret_fp:d04bdcb45583:facts=[5b2470e537,7db7d19d6b]` | `ebb64c4ed0e0` |
| CRITICAL | `CORR-008` | `T1071.001` | Host alert shares file hash with IDS or network telemetry (ebb64c4ed0e0) | `app.js` | `corr:CORR-008:entity=hash:ebb64c4ed0e0c6a1dbee5995ae961868fdd111ac5e7c91e481831ff3b09e818f:facts=[6a71e82d41,7f05b9b633,81ea8720c8]` | `ebb64c4ed0e0` |
| HIGH | `ZIZMOR-TEMPLATE-INJECTION` | `T1195.002, T1059` | template-injection: code injection via template expansion | `.github/workflows/ci.yml` | `line:7-7:audit:template-injection` | `3b451b5603d0` |
| HIGH | `SURICATA-ALERT-2099001` | `T1071.001` | ET MALWARE Synthetic Beacon | `ids_stream.log` | `eve:alert:line:1:flow:424242` | `1da4f05575b7` |
| HIGH | `SECRET-GITHUB-PAT` | `T1552.001` | Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure. (fp:d04bdcb45583) | `app.js` | `line:1:rule:github-pat` | `ebb64c4ed0e0` |
| HIGH | `SARIF-OPENGREP-TMP.CG6_IN.RULES.JS-DANGEROUS-EVAL` | `-` | Opengrep Finding: tmp.cg6_in.rules.js-dangerous-eval | `app.js` | `line:3-3:rule:tmp.cg6_in.rules.js-dangerous-eval` | `ebb64c4ed0e0` |
| HIGH | `TRIVY-SECRET-GITHUB-PAT` | `T1552.001` | GitHub PAT (fp:d04bdcb45583) | `package-lock.json` | `line:1:trivy-secret:github-pat` | `83d645fbebe0` |
| HIGH | `YARA-DANGEROUSEVALJS` | `-` | DangerousEvalJS: Contains dynamic eval() sink | `app.js` | `offset:0x60:$s:rule:DangerousEvalJS` | `ebb64c4ed0e0` |
| HIGH | `HAYABUSA-F481A1F3-969E-4187-B3A5-B47C272BFEBD` | `T1070.001` | Important Log File Cleared | `evtx/DE_104_system_log_cleared.evtx` | `channel:Sys:eid:104:record:27736` | `5579cdca073e` |
| HIGH | `HAYABUSA-C2F690AC-53F8-4745-8CFE-7127DDA28C74` | `T1070.001` | Log Cleared | `evtx/DE_1102_security_log_cleared.evtx` | `channel:Sec:eid:1102:record:452811` | `a0615707b547` |
| HIGH | `HAYABUSA-D5E4FB89-B027-43BF-BD3A-2E7F74F105AC` | `-` | Proc Exec (Sysmon Alert) | `evtx/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | `channel:Sysmon:eid:1:record:20012` | `329b2a8c70d4` |
| HIGH | `CORR-003` | `T1195.002, T1552.001` | CI supply-chain exposure amplified by reachable credential fingerprints | `.github/workflows/ci.yml` | `corr:CORR-003:facts=[060189c454,5b2470e537,e21fea7e3f]` | `3b451b5603d0` |
| HIGH | `CORR-007` | `T1195.002, T1552.001` | SAST or SCA finding in the same file as an exposed credential or workflow (app.js) | `app.js` | `corr:CORR-007:entity=file:app.js:facts=[5b2470e537,b75aa85348]` | `ebb64c4ed0e0` |
| HIGH | `CORR-009` | `T1195.002, T1190` | Vulnerable package confirmed in SBOM dependency graph (hono@4.0.0) | `bom_drop.whatever` | `corr:CORR-009:entity=package:pkg:npm/hono@4.0.0:facts=[83b481365e,b4f621393e,f31d431013]` | `8cad91bb3de4` |
| HIGH | `CORR-010` | `T1071.004, T1071.001` | Suricata alert matches Zeek or TShark domain telemetry (beacon.example) | `ids_stream.log` | `corr:CORR-010:entity=domain:beacon.example:facts=[ddfb147113,ff91703805]` | `1da4f05575b7` |
| HIGH | `CORR-011` | `T1071.001` | Suricata alert matches Zeek or TShark IP telemetry (10.0.0.5) | `ids_stream.log` | `corr:CORR-011:entity=ip:10.0.0.5:facts=[6a71e82d41,ddfb147113,ff91703805]` | `1da4f05575b7` |
| HIGH | `CORR-011` | `T1071.001` | Suricata alert matches Zeek or TShark IP telemetry (203.0.113.42) | `ids_stream.log` | `corr:CORR-011:entity=ip:203.0.113.42:facts=[6a71e82d41,ddfb147113,ff91703805]` | `1da4f05575b7` |
| MEDIUM | `ZIZMOR-EXCESSIVE-PERMISSIONS` | `T1195.002` | excessive-permissions: overly broad permissions | `.github/workflows/ci.yml` | `line:4-8:audit:excessive-permissions` | `3b451b5603d0` |
| MEDIUM | `HAYABUSA-3AC6BF98-E71D-4397-8B44-B8A80D8FB058` | `-` | Proc Injection | `evtx/apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx` | `channel:Sysmon:eid:8:record:4865` | `a623b11315ea` |
| INFO | `INV-WORKFLOW` | `-` | GitHub Actions workflow detected | `.github/workflows/ci.yml` | `file:header` | `3b451b5603d0` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `evtx/DE_104_system_log_cleared.evtx` | `magic:evtx` | `5579cdca073e` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `evtx/DE_1102_security_log_cleared.evtx` | `magic:evtx` | `a0615707b547` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `evtx/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | `magic:evtx` | `329b2a8c70d4` |
| INFO | `INV-EVTX` | `-` | Forensic EVTX artifact detected | `evtx/apt10_jjs_sideloading_prochollowing_persist_as_service_sysmon_1_7_8_13.evtx` | `magic:evtx` | `a623b11315ea` |
| INFO | `SBOM-COMP` | `-` | SBOM component demo-app@1.0.0 | `bom_drop.whatever` | `sbom:component:pkg:npm/demo-app@1.0.0` | `8cad91bb3de4` |
| INFO | `SBOM-COMP` | `-` | SBOM component hono@4.0.0 | `bom_drop.whatever` | `sbom:component:pkg:npm/hono@4.0.0` | `8cad91bb3de4` |
| INFO | `SURICATA-FILEINFO` | `-` | Suricata observed file app.js | `ids_stream.log` | `eve:fileinfo:line:2:flow:424243` | `1da4f05575b7` |
| INFO | `ZEEK-DNS` | `-` | Zeek DNS query beacon.example | `net_meta.ndjson` | `zeek:dns:CZ1` | `dc4f8d4b400a` |
| INFO | `ZEEK-FILES` | `-` | Zeek file hash ebb64c4ed0e0 | `net_meta.ndjson` | `zeek:files:FZ1` | `dc4f8d4b400a` |
