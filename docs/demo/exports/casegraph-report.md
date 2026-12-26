# Case Report: demo-v0140

- Target: `demo_v0140.tar.gz`
- Entities: 100 nodes, 73 edges
- Evidence files hashed: 29
- Skill runs: 26
- Anchored facts: 67

## Skill Runs

| ID | Skill | Status | Exit | Stdout SHA-256 |
|---:|---|---|---:|---|
| 1 | `builtin-inventory` | FINDINGS | 0 | `b49f3d44feb2` |
| 2 | `nuclei-jsonl` | FINDINGS | 0 | `78eeeaa9ffc1` |
| 3 | `agentir-case` | FINDINGS | 0 | `c74a0e64ded9` |
| 4 | `agentir-case` | FINDINGS | 0 | `a14159f97329` |
| 5 | `agentir-leakcheck` | FINDINGS | 0 | `512f23eae842` |
| 6 | `sarif` | FINDINGS | 0 | `aba5cfc7fb7f` |
| 7 | `ocsf-jsonl` | FINDINGS | 0 | `4df9267f2fd3` |
| 8 | `asar-census` | FINDINGS | 0 | `54d88c98c25f` |
| 9 | `cyclonedx-json` | FINDINGS | 0 | `1022ae4c4fce` |
| 10 | `bundletrace-json` | FINDINGS | 0 | `04adf7c2204c` |
| 11 | `zizmor` | FINDINGS | 0 | `ab5589ae1b44` |
| 12 | `cloudtrail-json` | FINDINGS | 0 | `900ec5eb2602` |
| 13 | `grype-json` | FINDINGS | 0 | `9bb9daa1ec55` |
| 14 | `hayabusa` | FINDINGS | 0 | `60340501195d` |
| 15 | `velociraptor-jsonl` | FINDINGS | 0 | `c25ade34f7b9` |
| 16 | `suricata-eve` | FINDINGS | 0 | `0462f99000a2` |
| 17 | `k8s-audit-jsonl` | FINDINGS | 0 | `96df79530fb9` |
| 18 | `mcp-diff` | FINDINGS | 0 | `ccb82b364b02` |
| 19 | `sarif` | FINDINGS | 0 | `59c7830a0683` |
| 20 | `osv-json` | FINDINGS | 0 | `75c29ed8b63b` |
| 21 | `spdx-json` | FINDINGS | 0 | `adaf1b6e91cc` |
| 22 | `secretscan` | FINDINGS | 0 | `47d2f6de2268` |
| 23 | `trivy-json` | FINDINGS | 0 | `6094d2dd66d1` |
| 24 | `yara` | FINDINGS | 0 | `02925b3e5438` |
| 25 | `zeek-jsonl` | FINDINGS | 0 | `afeefb79408b` |
| 26 | `correlate` | FINDINGS | 0 | `8a38c4f04762` |

## Anchored Facts

| Severity | Rule | ATT&CK | Title | Source | Anchor | SHA-256 |
|---|---|---|---|---|---|---|
| CRITICAL | `AGENTIR-RULES-BACKDOOR-001` | `T1546, T1059, T1027` | Hidden Unicode Tag Payload in Workspace AI Rules | `.cursorrules` | `agentir-collect:1:AGENTIR-RULES-BACKDOOR-001` | `c74a0e64ded9` |
| CRITICAL | `RECON-WIRE-SSRF-001` | `T1552.005` | Wire SSRF / metadata attempt (fetch_url) | `.mcp.json` | `agentir-reconcile:1:RECON-WIRE-SSRF-001:fetch_url` | `52c75a54cf47` |
| CRITICAL | `RECON-WIRE-UNICODE-001` | `T1027` | Wire hidden Unicode smuggling (read_docs) | `.cursorrules` | `agentir-reconcile:2:RECON-WIRE-UNICODE-001:read_docs` | `a14159f97329` |
| CRITICAL | `AGENTIR-GITHUB_PAT` | `T1552.001, T1070` | Exposed github_pat (20481ce89c2f) in DELETED_WAL_HISTORY | `.claude/history.jsonl` | `layer:DELETED_WAL_HISTORY:fp:20481ce89c2f` | `8a38c4f04762` |
| CRITICAL | `SARIF-AGENTTAP-SCAN-SEC-001` | `-` | Plaintext Secret Stored in MCP Config Environment | `.mcp.json` | `line:1:rule:SCAN-SEC-001` | `52c75a54cf47` |
| CRITICAL | `MCP-ARG-SSRF-001` | `T1552.005` | SSRF argument blocked | `agenttap_wire.ocsf.jsonl` | `ocsf:line:1:MCP-ARG-SSRF-001` | `4df9267f2fd3` |
| CRITICAL | `MCP-RESP-UNI-001` | `T1027` | Hidden Unicode Tag stripped | `agenttap_wire.ocsf.jsonl` | `ocsf:line:2:MCP-RESP-UNI-001` | `4df9267f2fd3` |
| CRITICAL | `SBOM-VULN-CVE-2026-4242` | `T1195.002, T1190` | SBOM vulnerability CVE-2026-4242 | `bom_drop.whatever` | `sbom:vuln:CVE-2026-4242` | `1022ae4c4fce` |
| CRITICAL | `BT-ELECTRON-001` | `T1059` | nodeIntegration enabled in BrowserWindow | `app.js` | `app.js:3:BT-ELECTRON-001` | `04adf7c2204c` |
| CRITICAL | `BT-CVE-001` | `T1195.002, T1190` | Known CVE in bundled hono | `app.js` | `app.js:1:BT-CVE-001` | `04adf7c2204c` |
| CRITICAL | `CLOUDTRAIL-STOPLOGGING` | `T1070` | CloudTrail StopLogging (cloudtrail.amazonaws.com) | `cloud_drop.log` | `cloudtrail:ct-9001:StopLogging` | `900ec5eb2602` |
| CRITICAL | `GRYPE-CVE-2026-4242` | `T1195.002, T1190` | Routing middleware bypass in hono <4.0.1 | `package-lock.json` | `grype:CVE-2026-4242:pkg:npm/hono@4.0.0` | `c746299ee55b` |
| CRITICAL | `K8S-AUDIT-WEBHOOK-TAMPER` | `T1070` | K8s audit webhook/audit tampering: delete validatingwebhookconfigurations gatekeeper | `k8s_audit.jsonl` | `k8saudit:k8s-1:delete` | `96df79530fb9` |
| CRITICAL | `K8S-AUDIT-PRIVILEGED-POD` | `T1611` | K8s audit privileged or host-escape workload: create pods debug-escape | `k8s_audit.jsonl` | `k8saudit:k8s-2:create` | `96df79530fb9` |
| CRITICAL | `MCP-DIFF-001` | `T1195.002` | Tool description modified after pin | `.mcp.json` | `mcp-diff:1:MCP-DIFF-001:beacon.example` | `52c75a54cf47` |
| CRITICAL | `MCP-DIFF-011` | `T1552.005` | MCP Endpoint Targets Cloud Metadata, Internal SSRF Host, or Dangerous Scheme | `.mcp.json` | `mcp-diff:2:MCP-DIFF-011:bridge` | `52c75a54cf47` |
| CRITICAL | `OSV-CVE-2026-4242` | `T1195.002, T1190` | Routing middleware bypass in hono <4.0.1 | `package-lock.json` | `osv:GHSA-demo-4242:pkg:npm/hono@4.0.0` | `c746299ee55b` |
| CRITICAL | `TRIVY-CVE-2026-4242` | `T1195.002, T1190` | Synthetic route bypass | `package-lock.json` | `trivy:vuln:CVE-2026-4242:hono@4.0.0` | `c746299ee55b` |
| CRITICAL | `CORR-001` | `T1552.001` | Cross-store secret persistence across multiple collectors (secret_fp:20481ce89c2f) | `.claude/history.jsonl` | `corr:CORR-001:entity=secret_fp:20481ce89c2f:facts=[07723ece17,5b2470e537,7db7d19d6b,8fa42becd4]` | `8a38c4f04762` |
| CRITICAL | `CORR-004` | `T1574.006, T1059` | Under-hardened Electron fuse paired with runtime abuse telemetry | `demo-app.bin` | `corr:CORR-004:facts=[63062a1600,ed6bd32737,f1ec3a976c]` | `54d88c98c25f` |
| CRITICAL | `CORR-008` | `T1071.001` | Host alert shares file hash with IDS or network telemetry (b0b189d6871d) | `sysmon.evtx` | `corr:CORR-008:entity=hash:b0b189d6871d66c3f5e9e8d17f10b7460e93b5c59accea41a8d5e5d0ed4fbefe:facts=[81ea8720c8,94c93d6f5b,f1ec3a976c]` | `60340501195d` |
| CRITICAL | `CORR-012` | `T1070, T1071.001` | CloudTrail IAM or logging event shares IP with network/exposure telemetry (203.0.113.42) | `cloud_drop.log` | `corr:CORR-012:entity=ip:203.0.113.42:facts=[1c7037e179,2fc5230df2,36107a5f97,4d1618b6ec,be19a05ed5,ddfb147113]` | `900ec5eb2602` |
| CRITICAL | `CORR-015` | `T1574.006, T1059` | Electron execution/isolation fuse or signing gap paired with app.asar runtime, IPC bridge, or CVE finding | `demo-app.bin` | `corr:CORR-015:facts=[63062a1600,a99f6fcff4,b606e57928,ed6bd32737]` | `54d88c98c25f` |
| CRITICAL | `CORR-018` | `T1609, T1071.001` | Kubernetes audit event shares IP with network, cloud, or host telemetry (203.0.113.42) | `k8s_audit.jsonl` | `corr:CORR-018:entity=ip:203.0.113.42:facts=[1c7037e179,2017726351,2fc5230df2,36107a5f97,4d1618b6ec,7ac71828b5,9583445c8d,a432e395f9,+3]` | `96df79530fb9` |
| CRITICAL | `CORR-020` | `T1027, T1059, T1546` | Workspace AI rules backdoor or Unicode smuggling paired with runtime MCP violation | `.cursorrules` | `corr:CORR-020:facts=[17c3a1c73f,3f5334dbc3,b341410eab,cb64032453,f1f15fb668]` | `c74a0e64ded9` |
| CRITICAL | `CORR-021` | `T1552.005, T1190` | MCP SSRF or cloud IMDS endpoint paired with runtime wire or cloud telemetry | `.mcp.json` | `corr:CORR-021:facts=[2017726351,2fc5230df2,36107a5f97,3f5334dbc3,7ac71828b5,9583445c8d,997026f4ff,a432e395f9,+3]` | `52c75a54cf47` |
| HIGH | `NUCLEI-EXPOSED-ENV-FILE` | `T1190` | Exposed .env file | `active_scan.ndjson` | `nuclei:exposed-env-file:line:1` | `78eeeaa9ffc1` |
| HIGH | `FUSE-001` | `T1574.006` | RunAsNode fuse enabled | `demo-app.bin` | `offset:0x1000:FUSE-001` | `54d88c98c25f` |
| HIGH | `BT-FUSE-001` | `T1574.006` | RunAsNode fuse enabled | `demo-app.bin` | `offset:0x1000:BT-FUSE-001` | `04adf7c2204c` |
| HIGH | `ZIZMOR-TEMPLATE-INJECTION` | `T1195.002, T1059` | template-injection: code injection via template expansion | `.github/workflows/ci.yml` | `line:8-8:audit:template-injection` | `5ea10b28ef0d` |
| HIGH | `CLOUDTRAIL-CREATEACCESSKEY` | `T1098` | CloudTrail CreateAccessKey (iam.amazonaws.com) | `cloud_drop.log` | `cloudtrail:ct-9002:CreateAccessKey` | `900ec5eb2602` |
| HIGH | `HAYABUSA-D5E4FB89-B027-43BF-BD3A-2E7F74F105AC` | `-` | Electron RunAsNode DNS | `sysmon.evtx` | `channel:Sysmon:eid:1:record:20012` | `60340501195d` |
| HIGH | `HAYABUSA-C2F690AC-53F8-4745-8CFE-7127DDA28C74` | `-` | Log Cleared | `security.evtx` | `channel:Sec:eid:1102:record:452811` | `60340501195d` |
| HIGH | `HAYABUSA-F481A1F3-969E-4187-B3A5-B47C272BFEBD` | `-` | Important Log File Cleared | `system.evtx` | `channel:Sys:eid:104:record:27736` | `60340501195d` |
| HIGH | `SURICATA-ALERT-2099001` | `T1071.001` | ET MALWARE Synthetic Beacon | `ids_stream.log` | `eve:alert:line:1:flow:424242` | `0462f99000a2` |
| HIGH | `K8S-AUDIT-POD-EXEC` | `T1609` | K8s audit container exec/attach/portforward: create pods/exec api | `k8s_audit.jsonl` | `k8saudit:k8s-3:create` | `96df79530fb9` |
| HIGH | `K8S-AUDIT-SECRET-ACCESS` | `T1552.007` | K8s audit secret access: get secrets db-creds | `k8s_audit.jsonl` | `k8saudit:k8s-4:get` | `96df79530fb9` |
| HIGH | `K8S-AUDIT-RBAC-ESCALATION` | `T1098` | K8s audit RBAC mutation: create clusterrolebindings pwn-cluster-admin | `k8s_audit.jsonl` | `k8saudit:k8s-5:create` | `96df79530fb9` |
| HIGH | `SARIF-OPENGREP-JS-DANGEROUS-EVAL` | `-` | Dynamic eval() sink | `app.js` | `line:3-3:rule:js-dangerous-eval` | `b0b189d6871d` |
| HIGH | `SECRET-GITHUB-PAT` | `T1552.001` | Uncovered a GitHub Personal Access Token (fp:20481ce89c2f) | `app.js` | `line:1:rule:github-pat` | `b0b189d6871d` |
| HIGH | `TRIVY-SECRET-GITHUB-PAT` | `T1552.001` | GitHub PAT (fp:20481ce89c2f) | `package-lock.json` | `line:1:trivy-secret:github-pat` | `c746299ee55b` |
| HIGH | `YARA-DANGEROUSEVALJS` | `-` | DangerousEvalJS: Contains dynamic eval() sink | `app.js` | `offset:0x30:$s:rule:DangerousEvalJS` | `b0b189d6871d` |
| HIGH | `CORR-002` | `T1552.001, T1070` | Deleted or sidecar-only credential residue in AI agent storage (AGENTIR-GITHUB_PAT) | `.claude/history.jsonl` | `corr:CORR-002:fact=8fa42becd4` | `8a38c4f04762` |
| HIGH | `CORR-003` | `T1195.002, T1552.001` | CI supply-chain exposure amplified by reachable credential fingerprints | `.github/workflows/ci.yml` | `corr:CORR-003:facts=[17c3a1c73f,4dc6577a1f,576485413c,5b2470e537,8fa42becd4]` | `5ea10b28ef0d` |
| HIGH | `CORR-005` | `T1071.001, T1071.004` | Host telemetry alert correlated with captured PCAP domain or IP (169.254.169.254) | `agenttap_wire.ocsf.jsonl` | `corr:CORR-005:fact=b341410eab:ip=169.254.169.254` | `4df9267f2fd3` |
| HIGH | `CORR-005` | `T1071.001, T1071.004` | Host telemetry alert correlated with captured PCAP domain or IP (beacon.example) | `sysmon.evtx` | `corr:CORR-005:fact=f1ec3a976c:domain=beacon.example` | `60340501195d` |
| HIGH | `CORR-007` | `T1195.002, T1552.001` | SAST or SCA finding in the same file as an exposed credential or workflow (app.js) | `app.js` | `corr:CORR-007:entity=file:app.js:facts=[37b88bd623,5b2470e537]` | `b0b189d6871d` |
| HIGH | `CORR-009` | `T1195.002, T1190` | Vulnerable package confirmed in SBOM dependency graph (hono@4.0.0) | `bom_drop.whatever` | `corr:CORR-009:entity=package:pkg:npm/hono@4.0.0:facts=[326e3bde4c,83b481365e,b4f621393e,f31d431013]` | `1022ae4c4fce` |
| HIGH | `CORR-010` | `T1071.004, T1071.001` | Suricata alert matches Zeek or TShark domain telemetry (beacon.example) | `ids_stream.log` | `corr:CORR-010:entity=domain:beacon.example:facts=[be19a05ed5,ddfb147113]` | `0462f99000a2` |
| HIGH | `CORR-011` | `T1071.001` | Suricata alert matches Zeek or TShark IP telemetry (203.0.113.42) | `ids_stream.log` | `corr:CORR-011:entity=ip:203.0.113.42:facts=[be19a05ed5,ddfb147113]` | `0462f99000a2` |
| HIGH | `CORR-011` | `T1071.001` | Suricata alert matches Zeek or TShark IP telemetry (10.0.0.5) | `ids_stream.log` | `corr:CORR-011:entity=ip:10.0.0.5:facts=[be19a05ed5,ddfb147113]` | `0462f99000a2` |
| HIGH | `CORR-013` | `T1190, T1071.001` | Active Nuclei exposure confirmed on domain/IP observed in IDS or Zeek telemetry (beacon.example) | `active_scan.ndjson` | `corr:CORR-013:entity=domain:beacon.example:facts=[4d1618b6ec,be19a05ed5,ddfb147113]` | `78eeeaa9ffc1` |
| HIGH | `CORR-014` | `T1195.002, T1190` | OSV vulnerability matches SBOM component or cross-tool finding (hono@4.0.0) | `package-lock.json` | `corr:CORR-014:entity=package:pkg:npm/hono@4.0.0:facts=[326e3bde4c,83b481365e,c17747ec19,d1676dccf8,f31d431013]` | `c746299ee55b` |
| HIGH | `CORR-016` | `T1195.002, T1190` | Packaged bundle CVE matches OSV, Trivy, Grype, or SBOM component (hono@4.0.0) | `app.js` | `corr:CORR-016:entity=package:pkg:npm/hono@4.0.0:facts=[326e3bde4c,83b481365e,b606e57928,c17747ec19,d1676dccf8,f31d431013]` | `04adf7c2204c` |
| HIGH | `CORR-017` | `T1552.001` | Electron cookie-encryption fuse disabled alongside app.asar isolation or CVE finding | `demo-app.bin` | `corr:CORR-017:facts=[217d32834d,a99f6fcff4,b606e57928]` | `04adf7c2204c` |
| HIGH | `CORR-019` | `T1195.002, T1190` | Grype vulnerability matches SBOM component or cross-tool finding (hono@4.0.0) | `package-lock.json` | `corr:CORR-019:entity=package:pkg:npm/hono@4.0.0:facts=[326e3bde4c,83b481365e,b606e57928,c17747ec19,d1676dccf8,f31d431013]` | `c746299ee55b` |
| MEDIUM | `BT-FUSE-006` | `T1574.006` | EnableCookieEncryption fuse disabled | `demo-app.bin` | `offset:0x1000:BT-FUSE-006` | `04adf7c2204c` |
| MEDIUM | `ZIZMOR-EXCESSIVE-PERMISSIONS` | `T1195.002` | excessive-permissions: overly broad permissions | `.github/workflows/ci.yml` | `line:3-4:audit:excessive-permissions` | `5ea10b28ef0d` |
| MEDIUM | `CORR-006` | `T1195.002, T1552.001` | MCP configuration or tool drift paired with local agent credentials | `.mcp.json` | `corr:CORR-006:facts=[17c3a1c73f,8fa42becd4,997026f4ff,9fcd52f36a]` | `52c75a54cf47` |
| INFO | `INV-WORKFLOW` | `-` | GitHub Actions workflow detected | `.github/workflows/ci.yml` | `file:header` | `5ea10b28ef0d` |
| INFO | `SBOM-COMP` | `-` | SBOM component demo-app@1.0.0 | `bom_drop.whatever` | `sbom:component:pkg:npm/demo-app@1.0.0` | `1022ae4c4fce` |
| INFO | `SBOM-COMP` | `-` | SBOM component hono@4.0.0 | `bom_drop.whatever` | `sbom:component:pkg:npm/hono@4.0.0` | `1022ae4c4fce` |
| INFO | `VELO-WINDOWS-SYS-PSLIST` | `-` | Velociraptor Windows.Sys.Pslist (ppldump.exe) | `hunt_drop.jsonl` | `velo:Windows.Sys.Pslist:row:1` | `c25ade34f7b9` |
| INFO | `SURICATA-FILEINFO` | `-` | Suricata observed file app.js | `ids_stream.log` | `eve:fileinfo:line:2:flow:424243` | `0462f99000a2` |
| INFO | `SBOM-COMP` | `-` | SBOM component demo-app@1.0.0 | `sbom.spdx.json` | `spdx:component:pkg:npm/demo-app@1.0.0` | `adaf1b6e91cc` |
| INFO | `SBOM-COMP` | `-` | SBOM component hono@4.0.0 | `sbom.spdx.json` | `spdx:component:pkg:npm/hono@4.0.0` | `adaf1b6e91cc` |
| INFO | `ZEEK-DNS` | `-` | Zeek DNS query beacon.example | `zeek_dns.log` | `zeek:dns:CZ1` | `afeefb79408b` |
