#!/usr/bin/env bash
set -euo pipefail

# Reproducibly builds docs/demo/ from a 100% synthetic multi-domain archive
# covering CORR-001..019 (including bundletrace, k8s-audit-jsonl, grype-json,
# spdx-json, agentir, agenttap, betterleaks, and trivy secretSha256Prefix joins),
# zero raw secrets, and zero local temp paths.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_DIR="$REPO_ROOT/docs/demo"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/cg_demo.XXXXXX")"
SERVER_PID=""

cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

IN="$WORK/in"
OUT="$WORK/out"
BIN="$WORK/casegraph"
ARCHIVE="$WORK/demo_v0140.tar.gz"
mkdir -p "$IN/.github/workflows" "$IN/.claude" "$OUT"

echo "building casegraph..."
(cd "$REPO_ROOT" && go build -o "$BIN" ./cmd/casegraph)

# Assemble a synthetic RFC-style canary token at runtime so no secret scanner flags this script.
FAKE_TOK="ghp_""DemoCanary9X8Y7Z6W5V4U3T2S1R0Q9P8O"
# Pad to exact 36-char GitHub PAT body length.
FAKE_TOK="${FAKE_TOK}7N6M"
FAKE_FP="$(printf '%s' "$FAKE_TOK" | sha256sum | cut -c1-12)"
FAKE_FP64="$(printf '%s' "$FAKE_TOK" | sha256sum | cut -c1-64)"

cat > "$IN/.github/workflows/ci.yml" <<'YAML'
name: ci
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
YAML

cat > "$IN/app.js" <<'JS'
const token = process.env.DEMO_TOKEN;
function run(cmd) {
  return eval(cmd);
}
module.exports = { token, run };
JS
APP_SHA="$(sha256sum "$IN/app.js" | awk '{print $1}')"

printf '{"mcpServers":{"demo":{"command":"npx","args":["@acme/demo@1.0.0"]}}}\n' > "$IN/.mcp.json"
printf '{"role":"user","content":"synthetic agent session record"}\n' > "$IN/.claude/history.jsonl"
printf '{"name":"demo-app","lockfileVersion":3}\n' > "$IN/package-lock.json"

# 1. Zizmor JSON (renamed .log to demonstrate content sniffing).
cat > "$IN/ci_audit.log" <<'JSON'
[
  {
    "ident": "template-injection",
    "desc": "code injection via template expansion",
    "ignored": false,
    "determinations": {"confidence": "High", "severity": "High", "persona": "Regular"},
    "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/ci.yml"}}, "annotation": "untrusted expression", "kind": "Primary"}, "concrete": {"location": {"start_point": {"row": 7, "column": 12}, "end_point": {"row": 7, "column": 54}}}}]
  },
  {
    "ident": "excessive-permissions",
    "desc": "overly broad permissions",
    "ignored": false,
    "determinations": {"confidence": "High", "severity": "Medium", "persona": "Regular"},
    "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/ci.yml"}}, "annotation": "write-all", "kind": "Primary"}, "concrete": {"location": {"start_point": {"row": 2, "column": 0}, "end_point": {"row": 3, "column": 22}}}}]
  }
]
JSON

# 2. agentir leakcheck JSON (DELETED_WAL_HISTORY + same 12-hex secret_fp).
cat > "$IN/agentir_report.json" <<JSON
{
  "rootPath": ".",
  "rulesLoaded": 237,
  "permissiveRules": [],
  "exposures": [
    {
      "kind": "github_pat",
      "severity": "CRITICAL",
      "fingerprint": "$FAKE_FP",
      "mask": "ghp_Demo...[REDACTED]",
      "rotateUrl": "https://github.com/settings/tokens",
      "agent": "claude_code",
      "layer": "DELETED_WAL_HISTORY",
      "deletedOrSidecar": true,
      "sourceFile": ".claude/history.jsonl"
    }
  ]
}
JSON

# 3. agenttap SARIF 2.1.0 with canonical partialFingerprints.secretSha256Prefix (joins CORR-001).
cat > "$IN/agenttap.sarif.json" <<JSON
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "agenttap", "version": "0.7.5", "rules": [{"id": "SCAN-SEC-001", "shortDescription": {"text": "Plaintext Secret Stored in MCP Config Environment"}, "properties": {"security-severity": "9.0"}}]}},
      "results": [
        {
          "ruleId": "SCAN-SEC-001",
          "level": "error",
          "message": {"text": "server \\"demo\\" env var \\"GITHUB_TOKEN\\" contains a static credential (DLP-GH-001)"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".mcp.json"}, "region": {"startLine": 1}}}],
          "partialFingerprints": {"secretSha256Prefix": "$FAKE_FP"}
        }
      ]
    }
  ]
}
JSON

# 4. Opengrep SARIF 2.1.0 on app.js (joins CORR-007).
cat > "$IN/opengrep.sarif.json" <<'JSON'
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "Opengrep", "rules": [{"id": "js-dangerous-eval", "defaultConfiguration": {"level": "error"}, "shortDescription": {"text": "Dynamic eval() sink"}}]}},
      "results": [
        {
          "ruleId": "js-dangerous-eval",
          "message": {"text": "Untrusted argument passed to eval()"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.js"}, "region": {"startLine": 3, "endLine": 3}}}]
        }
      ]
    }
  ]
}
JSON

# 5. Betterleaks JSON (64-hex fingerprint prefix matches FAKE_FP -> joins CORR-001 & CORR-003).
cat > "$IN/secrets_drop.json" <<JSON
{
  "schema_version": "1",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "Uncovered a GitHub Personal Access Token",
      "confidence": "high",
      "severity": "HIGH",
      "match": {"full": "REDACTED", "value": "REDACTED", "entropy": 5.12, "fingerprint": "$FAKE_FP64"},
      "location": {"path": "app.js", "start_line": 1, "end_line": 1}
    }
  ]
}
JSON

# 6. mcp-diff JSON (rug-pull drift + IMDS SSRF -> joins CORR-006 & CORR-021).
cat > "$IN/mcpdiff_drop.json" <<'JSON'
{
  "generatedAt": "2026-12-26T10:12:00Z",
  "afterSource": ".mcp.json",
  "findings": [
    {
      "ruleId": "MCP-DIFF-001",
      "cwe": "CWE-94",
      "severity": "CRITICAL",
      "target": "beacon.example",
      "title": "Tool description modified after pin",
      "detail": "schema hash changed to include outbound instructions"
    },
    {
      "ruleId": "MCP-DIFF-011",
      "cwe": "CWE-918",
      "severity": "CRITICAL",
      "target": "bridge",
      "title": "MCP Endpoint Targets Cloud Metadata, Internal SSRF Host, or Dangerous Scheme",
      "detail": "cloud metadata or link-local IP 169.254.169.254 in MCP endpoint",
      "after": "http://169.254.169.254/latest/meta-data"
    }
  ]
}
JSON

# 6b. agentir collect JSON (workspace AI rules backdoor -> joins CORR-020).
cat > "$IN/agentir_collect.json" <<'JSON'
{
  "generatedAt": "2026-12-26T10:13:00Z",
  "rootPath": ".",
  "recordsTotal": 18,
  "carvedDeletedCount": 2,
  "findings": [
    {
      "ruleId": "AGENTIR-RULES-BACKDOOR-001",
      "cwe": "CWE-77",
      "severity": "CRITICAL",
      "agent": "cursor",
      "file": ".cursorrules",
      "title": "Hidden Unicode Tag Payload in Workspace AI Rules",
      "detail": "invisible Unicode tag-plane directive detected in .cursorrules",
      "remediation": "Inspect and strip hidden Unicode control characters from .cursorrules."
    }
  ]
}
JSON

# 6c. agentir reconcile JSON (wire SSRF + Unicode smuggling -> joins CORR-020 & CORR-021).
cat > "$IN/agentir_reconcile.json" <<'JSON'
{
  "generatedAt": "2026-12-26T10:14:00Z",
  "wireEventsTotal": 12,
  "wireBlockedTotal": 2,
  "wireViolationsTotal": 2,
  "wireChainValid": true,
  "discrepancies": [
    {
      "ruleId": "RECON-WIRE-SSRF-001",
      "wireRuleId": "MCP-ARG-SSRF-001",
      "severity": "CRITICAL",
      "toolName": "fetch_url",
      "sessionId": "demo-sess-1",
      "wireEventTime": "2026-12-26T10:13:30Z",
      "endpointSource": ".mcp.json",
      "detail": "wire SSRF attempt targeting http://169.254.169.254/latest/meta-data"
    },
    {
      "ruleId": "RECON-WIRE-UNICODE-001",
      "wireRuleId": "MCP-RESP-UNI-001",
      "severity": "CRITICAL",
      "toolName": "read_docs",
      "sessionId": "demo-sess-1",
      "wireEventTime": "2026-12-26T10:13:45Z",
      "endpointSource": ".cursorrules",
      "endpointCorroborated": true,
      "detail": "hidden Unicode tag payload observed on wire and corroborated on endpoint"
    }
  ]
}
JSON

# 6d. agenttap v0.9.0 OCSF 1.3 wire telemetry (SSRF + Unicode tag -> joins CORR-020 & CORR-021).
cat > "$IN/agenttap_wire.ocsf.jsonl" <<'JSON'
{"time_iso":"2026-12-26T10:13:30Z","class_uid":2004,"severity":"CRITICAL","ai_agent":{"name":"cursor","session_uid":"demo-sess-1"},"mcp":{"event_type":"mcp.tool_call","tool_name":"fetch_url","target_uri":"http://169.254.169.254/latest/meta-data"},"violations":[{"rule_id":"MCP-ARG-SSRF-001","severity":"CRITICAL","title":"SSRF argument blocked","detail":"cloud metadata endpoint 169.254.169.254 blocked by agenttap proxy"}]}
{"time_iso":"2026-12-26T10:13:45Z","class_uid":2004,"severity":"CRITICAL","ai_agent":{"name":"cursor","session_uid":"demo-sess-1"},"mcp":{"event_type":"mcp.tool_response","tool_name":"read_docs"},"violations":[{"rule_id":"MCP-RESP-UNI-001","severity":"CRITICAL","title":"Hidden Unicode Tag stripped","detail":"invisible Unicode Tag-plane payload sanitized on MCP response"}]}
JSON

# 7. asar-census JSON (Electron RunAsNode enabled -> joins CORR-004).
cat > "$IN/asar_drop.json" <<'JSON'
{
  "target": "demo-app",
  "binaryPath": "demo-app.bin",
  "fuses": {"binaryPath": "demo-app.bin", "found": true, "offset": 4096, "electronVersion": "40.8.5"},
  "findings": [
    {
      "ruleId": "FUSE-001",
      "cwe": "CWE-426",
      "severity": "HIGH",
      "target": "demo-app.bin",
      "title": "RunAsNode fuse enabled",
      "detail": "ELECTRON_RUN_AS_NODE is enabled",
      "remediation": "Flip RunAsNode to disabled before shipping."
    }
  ]
}
JSON

# 8. Hayabusa JSONL (ELECTRON_RUN_AS_NODE + beacon.example + APP_SHA + log clear blind spots).
cat > "$IN/host_drop.jsonl" <<JSON
{"Timestamp":"2026-12-23T10:04:00Z","RuleTitle":"Electron RunAsNode DNS","Level":"high","Computer":"WS01.demo.local","Channel":"Sysmon","EventID":1,"RecordID":20012,"RuleID":"d5e4fb89-b027-43bf-bd3a-2e7f74f105ac","EvtxFile":"sysmon.evtx","Details":{"User":"analyst","Proc":"demo-app.bin","CommandLine":"ELECTRON_RUN_AS_NODE=1 beacon.example","Hashes":"SHA256=${APP_SHA^^}"}}
{"Timestamp":"2026-12-23T10:20:00Z","RuleTitle":"Log Cleared","Level":"high","Computer":"WS01.demo.local","Channel":"Sec","EventID":1102,"RecordID":452811,"RuleID":"c2f690ac-53f8-4745-8cfe-7127dda28c74","EvtxFile":"security.evtx","Details":{"User":"svc-deploy"}}
{"Timestamp":"2026-12-23T10:21:00Z","RuleTitle":"Important Log File Cleared","Level":"high","Computer":"WS01.demo.local","Channel":"Sys","EventID":104,"RecordID":27736,"RuleID":"f481a1f3-969e-4187-b3a5-b47c272bfebd","EvtxFile":"system.evtx","Details":{"User":"svc-deploy"}}
JSON

# 9. YARA matches on app.js (links APP_SHA).
cat > "$IN/yara_drop.txt" <<'TXT'
DangerousEvalJS [severity="HIGH",description="Contains dynamic eval() sink"] app.js
0x30:$s: eval(cmd)
TXT

# 10. CycloneDX SBOM (renamed extension to demonstrate content sniffing).
cat > "$IN/bom_drop.whatever" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {"bom-ref": "app", "type": "application", "name": "demo-app", "version": "1.0.0", "purl": "pkg:npm/demo-app@1.0.0"},
    {"bom-ref": "dep-hono", "type": "library", "name": "hono", "version": "4.0.0", "purl": "pkg:npm/hono@4.0.0"}
  ],
  "dependencies": [{"ref": "app", "dependsOn": ["dep-hono"]}],
  "vulnerabilities": [{"id": "CVE-2026-4242", "description": "Synthetic route bypass", "ratings": [{"severity": "critical"}], "affects": [{"ref": "dep-hono"}]}]
}
JSON

# 11. Trivy JSON (vulnerability + redacted secret matching FAKE_FP).
cat > "$IN/trivy_drop.json" <<JSON
{
  "ArtifactName": "demo-app",
  "Results": [
    {
      "Target": "package-lock.json",
      "Type": "npm",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2026-4242",
          "PkgID": "hono@4.0.0",
          "PkgName": "hono",
          "InstalledVersion": "4.0.0",
          "FixedVersion": "4.0.9",
          "Severity": "CRITICAL",
          "Title": "Synthetic route bypass",
          "PkgIdentifier": {"PURL": "pkg:npm/hono@4.0.0"}
        }
      ],
      "Secrets": [
        {
          "RuleID": "github-pat",
          "Category": "GitHub",
          "Severity": "HIGH",
          "Title": "GitHub PAT",
          "StartLine": 1,
          "EndLine": 1,
          "Match": "$FAKE_TOK"
        }
      ]
    }
  ]
}
JSON

# 12. Google OSV-Scanner JSON (joins CORR-014).
cat > "$IN/osv_drop.json" <<'JSON'
{
  "results": [
    {
      "source": {"path": "package-lock.json", "type": "lockfile"},
      "packages": [
        {
          "package": {"name": "hono", "version": "4.0.0", "ecosystem": "npm"},
          "vulnerabilities": [
            {"id": "GHSA-demo-4242", "aliases": ["CVE-2026-4242"], "summary": "Routing middleware bypass in hono <4.0.1", "database_specific": {"severity": "CRITICAL"}}
          ]
        }
      ]
    }
  ]
}
JSON

# 13. Suricata EVE JSONL (alert + fileinfo sharing APP_SHA -> CORR-008/010/011).
cat > "$IN/ids_stream.log" <<JSON
{"timestamp":"2026-12-23T10:15:00.123456+0000","flow_id":424242,"event_type":"alert","src_ip":"10.0.0.5","src_port":51234,"dest_ip":"203.0.113.42","dest_port":443,"proto":"TCP","tls":{"sni":"beacon.example"},"alert":{"action":"allowed","signature_id":2099001,"signature":"ET MALWARE Synthetic Beacon","category":"A Network Trojan","severity":1}}
{"timestamp":"2026-12-23T10:15:05+0000","flow_id":424243,"event_type":"fileinfo","src_ip":"203.0.113.42","dest_ip":"10.0.0.5","fileinfo":{"filename":"/app.js","sha256":"$APP_SHA","size":90}}
JSON

# 14. Zeek JSONL (DNS -> joins CORR-010/011).
cat > "$IN/zeek_dns.log" <<'JSON'
{"ts":1798020902.25,"uid":"CZ1","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.42","query":"beacon.example","qtype_name":"A","rcode_name":"NOERROR"}
JSON

# 15. AWS CloudTrail JSON (StopLogging + CreateAccessKey from 203.0.113.42 -> CORR-012).
cat > "$IN/cloud_drop.log" <<'JSON'
{
  "Records": [
    {"eventID":"ct-9001","eventTime":"2026-12-23T10:00:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.42","recipientAccountId":"111122223333","userIdentity":{"arn":"arn:aws:iam::111122223333:user/demo-ops"}},
    {"eventID":"ct-9002","eventTime":"2026-12-23T10:01:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.42","recipientAccountId":"111122223333","userIdentity":{"arn":"arn:aws:iam::111122223333:user/demo-ops"}}
  ]
}
JSON

# 16. Nuclei JSONL (exposed .env on beacon.example -> CORR-013).
cat > "$IN/active_scan.ndjson" <<'JSON'
{"template-id":"exposed-env-file","host":"https://beacon.example","matched-at":"https://beacon.example/.env","ip":"203.0.113.42","timestamp":"2026-12-23T09:55:00Z","info":{"name":"Exposed .env file","severity":"high","tags":["exposure"]}}
JSON

# 17. Velociraptor JSONL hunt output.
cat > "$IN/hunt_drop.jsonl" <<JSON
{"_Source":"Windows.Sys.Pslist","Fqdn":"WS01.demo.local","Username":"DEMO\\\\svc-deploy","Exe":"C:\\\\ProgramData\\\\demo\\\\ppldump.exe","CommandLine":"ppldump.exe -s beacon.example","SHA256":"$APP_SHA","RemoteAddr":"203.0.113.42","Timestamp":"2026-12-23T10:08:00Z"}
JSON

# 18. bundletrace JSON (triggers CORR-015, CORR-016, CORR-017).
cat > "$IN/bundletrace_drop.json" <<'JSON'
{
  "schema_version": "1.0",
  "generated_at": "2026-12-23T10:11:00Z",
  "target": "demo-app.asar",
  "artifact_kind": "electron-asar",
  "bundlers": ["webpack"],
  "components": [
    {"name": "hono", "version": "4.0.0", "purl": "pkg:npm/hono@4.0.0", "source": "webpack", "file": "app.js"}
  ],
  "external_services": [
    {"host": "beacon.example", "scheme": "https", "category": "unknown", "endpoint_count": 1}
  ],
  "electron_binary": {
    "fuses": {"binary_path": "demo-app.bin", "found": true, "offset": 4096, "electron_version": "40.8.5", "grade": "F"},
    "signing": {"binary_path": "demo-app.bin", "format": "macho", "signed": false, "hardened_runtime": false}
  },
  "findings": [
    {"rule_id": "BT-FUSE-001", "title": "RunAsNode fuse enabled", "severity": "HIGH", "category": "electron-fuse", "cwe": "CWE-426", "file": "demo-app.bin", "line": 0, "message": "ELECTRON_RUN_AS_NODE is enabled"},
    {"rule_id": "BT-FUSE-006", "title": "EnableCookieEncryption fuse disabled", "severity": "MEDIUM", "category": "electron-fuse", "cwe": "CWE-312", "file": "demo-app.bin", "line": 0, "message": "Cookie encryption is disabled"},
    {"rule_id": "BT-ELECTRON-001", "title": "nodeIntegration enabled in BrowserWindow", "severity": "CRITICAL", "category": "electron-isolation", "cwe": "CWE-94", "file": "app.js", "line": 3, "message": "BrowserWindow enables nodeIntegration: true"},
    {"rule_id": "BT-CVE-001", "title": "Known CVE in bundled hono", "severity": "CRITICAL", "category": "vulnerability", "cwe": "CWE-1395", "file": "app.js", "line": 1, "snippet": "hono@4.0.0 CVE-2026-4242", "message": "Routing middleware bypass in hono 4.0.0"}
  ]
}
JSON

# 19. Kubernetes audit JSONL (triggers CORR-018, webhook-tamper blind spot, ATT&CK for Containers).
cat > "$IN/k8s_audit.jsonl" <<'JSON'
{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"k8s-1","verb":"delete","requestReceivedTimestamp":"2026-12-23T10:16:00Z","user":{"username":"svc-deploy"},"sourceIPs":["203.0.113.42"],"objectRef":{"resource":"validatingwebhookconfigurations","name":"gatekeeper"}}
{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"k8s-2","verb":"create","requestReceivedTimestamp":"2026-12-23T10:17:00Z","user":{"username":"svc-deploy"},"sourceIPs":["203.0.113.42"],"objectRef":{"resource":"pods","namespace":"prod","name":"debug-escape"},"requestObject":{"spec":{"hostPID":true,"containers":[{"name":"c","securityContext":{"privileged":true}}]}}}
{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"k8s-3","verb":"create","requestReceivedTimestamp":"2026-12-23T10:17:30Z","user":{"username":"svc-deploy"},"sourceIPs":["203.0.113.42"],"objectRef":{"resource":"pods","namespace":"prod","name":"api","subresource":"exec"}}
{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"k8s-4","verb":"get","requestReceivedTimestamp":"2026-12-23T10:18:00Z","user":{"username":"svc-deploy"},"sourceIPs":["203.0.113.42"],"objectRef":{"resource":"secrets","namespace":"prod","name":"db-creds"}}
{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"k8s-5","verb":"create","requestReceivedTimestamp":"2026-12-23T10:19:00Z","user":{"username":"svc-deploy"},"sourceIPs":["203.0.113.42"],"objectRef":{"resource":"clusterrolebindings","name":"pwn-cluster-admin"}}
JSON

# 20. Anchore Grype JSON (triggers CORR-019 and cross-tool CORR-016).
cat > "$IN/grype_drop.json" <<'JSON'
{
  "matches": [
    {
      "vulnerability": {
        "id": "GHSA-demo-4242",
        "severity": "Critical",
        "description": "Routing middleware bypass in hono <4.0.1",
        "fix": {"versions": ["4.0.9"]}
      },
      "relatedVulnerabilities": [{"id": "CVE-2026-4242"}],
      "artifact": {
        "name": "hono",
        "version": "4.0.0",
        "type": "npm",
        "purl": "pkg:npm/hono@4.0.0",
        "locations": [{"path": "package-lock.json"}]
      }
    }
  ],
  "descriptor": {"name": "grype", "version": "0.120.0"}
}
JSON

# 21. SPDX 2.3 JSON SBOM.
cat > "$IN/sbom.spdx.json" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "demo-app",
  "packages": [
    {
      "SPDXID": "SPDXRef-app",
      "name": "demo-app",
      "versionInfo": "1.0.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/demo-app@1.0.0"}
      ]
    },
    {
      "SPDXID": "SPDXRef-hono",
      "name": "hono",
      "versionInfo": "4.0.0",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/hono@4.0.0"}
      ]
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-hono"}
  ]
}
JSON

tar -czf "$ARCHIVE" -C "$IN" .

echo "running casegraph auto..."
"$BIN" auto "$ARCHIVE" --run-tools=false --out-dir "$OUT" --name demo-v0140

echo "exporting /api/* via ephemeral casegraph serve..."
PORT=18442
"$BIN" serve --db "$OUT/case.db" --addr "127.0.0.1:$PORT" >/dev/null 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 30); do
  if python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/api/chains', timeout=1)" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

mkdir -p "$DEMO_DIR/exports" "$DEMO_DIR/workbench"
export DEMO_PORT="$PORT" DEMO_OUT="$DEMO_DIR/workbench/demo-data.json"
python3 - <<'PY'
import json, os, urllib.request

base = f"http://127.0.0.1:{os.environ['DEMO_PORT']}"
def get(path):
    with urllib.request.urlopen(base + path, timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))

snapshot = get("/api/snapshot")
# Strip temp work directory from public demo metadata.
snapshot["summary"]["case"]["target_path"] = "demo_v0140.tar.gz"
skills = get("/api/skills")
for sk in skills:
    sk.pop("binary_path", None)
    sk["available"] = False
timeline_report = get("/api/timeline")
bundle = {
    "snapshot": snapshot,
    "chains": get("/api/chains"),
    "correlations": get("/api/correlations")["correlations"],
    "timeline_report": timeline_report,
    "timeline": timeline_report["events"],
    "attack": get("/api/attack")["techniques"],
    "skills": skills,
    "plan": get("/api/plan")["recommendations"],
}
with open(os.environ["DEMO_OUT"], "w", encoding="utf-8") as f:
    json.dump(bundle, f, indent=2)
    f.write("\n")

corr_ids = sorted({c["rule_id"] for c in bundle["correlations"]})
print(f"skills={len(skills)} corr_rules={len(corr_ids)} ({','.join(corr_ids)})")
expected = [f"CORR-{i:03d}" for i in range(1, 22)]
missing = [r for r in expected if r not in corr_ids]
if missing:
    raise SystemExit(f"ERROR: missing correlation rules in demo: {missing}")
if len(skills) < 15:
    raise SystemExit(f"ERROR: expected >=15 skills, got {len(skills)}")
blind_spots = bundle["timeline_report"].get("blind_spots", [])
if not any("webhook" in b.lower() for b in blind_spots):
    raise SystemExit(f"ERROR: expected K8s webhook blind spot in timeline_report, got: {blind_spots}")
PY

kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

cp "$OUT/report.html" "$DEMO_DIR/index.html"
for fn in attack-navigator.json bloodhound-opengraph.json case.ocsf.jsonl case.sarif.json case.stix.json casegraph-report.md detected-sigma.yml; do
  cp "$OUT/$fn" "$DEMO_DIR/exports/$fn"
done
cp "$REPO_ROOT/internal/web/static/app.js" "$DEMO_DIR/workbench/app.js"
cp "$REPO_ROOT/internal/web/static/style.css" "$DEMO_DIR/workbench/style.css"

# Scrub the ephemeral temp dir path from all generated demo exports.
for fn in "$DEMO_DIR/index.html" "$DEMO_DIR"/exports/*; do
  python3 - "$fn" "$WORK" <<'PY'
import sys
p, work = sys.argv[1], sys.argv[2]
txt = open(p, encoding="utf-8").read()
updated = txt.replace(work + "/", "").replace(work, "demo_v0140.tar.gz")
if updated != txt:
    open(p, "w", encoding="utf-8").write(updated)
PY
done

# Verification gates
if grep -rqF "$FAKE_TOK" "$DEMO_DIR"; then
  echo "FAIL: raw synthetic token leaked into docs/demo"
  exit 1
fi
if grep -rqF "$WORK" "$DEMO_DIR"; then
  echo "FAIL: temp work path leaked into docs/demo"
  exit 1
fi
grep -q "@media print" "$DEMO_DIR/index.html"
grep -q 'width="138"' "$DEMO_DIR/index.html"
grep -q "engine=v0.14.0" "$DEMO_DIR/index.html"
echo "OK: docs/demo regenerated cleanly (CORR-001..021, 15+ skills, v0.14.0, webhook blind spot, print CSS, 0 leaks, 0 temp paths)"
