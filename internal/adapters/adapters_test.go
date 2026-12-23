package adapters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinInventory(t *testing.T) {
	td := t.TempDir()
	wfDir := filepath.Join(td, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: ci\non: push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "app.asar"), []byte{4, 0, 0, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "capture.pcap"), []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "events.evtx"), []byte("ElfFile\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	delta, digest, err := RunBuiltinInventory(td, nil)
	if err != nil {
		t.Fatalf("RunBuiltinInventory: %v", err)
	}
	if len(digest) != 64 || len(delta.EvidenceFiles) != 4 {
		t.Fatalf("unexpected digest/count: %q len=%d", digest, len(delta.EvidenceFiles))
	}
	if len(delta.Facts) != 4 {
		t.Fatalf("expected 4 discovery facts (workflow, asar, pcap, evtx), got %d", len(delta.Facts))
	}
}

func TestParseAgentIRLeakcheck(t *testing.T) {
	raw := []byte(`{"rootPath":"/tmp/home","exposures":[{"kind":"anthropic_api_key","severity":"CRITICAL","fingerprint":"e6913f0dd94c","mask":"sk-ant-api...[REDACTED]","rotateUrl":"https://console.anthropic.com/settings/keys","agent":"claude_code","layer":"LIVE_TEXT","deletedOrSidecar":false,"sourceFile":"/tmp/home/.claude/history.jsonl"}]}`)
	d, err := ParseAgentIRLeakcheck(raw, ParseContext{TargetPath: "/tmp/home"})
	if err != nil || len(d.Facts) != 1 || len(d.Nodes) != 3 || len(d.Edges) != 2 {
		t.Fatalf("unexpected delta: %+v err=%v", d, err)
	}
	if d.Facts[0].RuleID != "AGENTIR-ANTHROPIC_API_KEY" {
		t.Fatalf("unexpected ruleId: %s", d.Facts[0].RuleID)
	}
}

func TestParseAsarCensus(t *testing.T) {
	raw := []byte(`{"target":"/apps/demo","binaryPath":"/apps/demo/demo.bin","fuses":{"binaryPath":"/apps/demo/demo.bin","found":true,"offset":4096,"electronVersion":"40.8.5"},"findings":[{"ruleId":"FUSE-CVE-2026-70597","cwe":"CWE-362","severity":"HIGH","target":"/apps/demo/demo.bin","title":"Outdated Electron","detail":"detected Electron/40.8.5","remediation":"Upgrade"}]}`)
	d, err := ParseAsarCensus(raw, ParseContext{TargetPath: "/apps/demo"})
	if err != nil || len(d.Facts) != 1 {
		t.Fatalf("unexpected delta: %+v err=%v", d, err)
	}
	if d.Facts[0].AnchorRef != "offset:0x1000:FUSE-CVE-2026-70597" {
		t.Fatalf("unexpected anchor: %s", d.Facts[0].AnchorRef)
	}
}

func TestParseSecretScanRedactsRawSecrets(t *testing.T) {
	rawSecret := "AKIA" + "IOSFODNN7EXAMPLE"
	gitleaks := []byte(`[{"RuleID":"aws-access-token","Description":"AWS key","File":"a.env","StartLine":3,"Secret":"` + rawSecret + `","Match":"AWS=` + rawSecret + `"}]`)
	d, err := ParseSecretScan(gitleaks, ParseContext{TargetPath: "/repo"})
	if err != nil || len(d.Facts) != 1 {
		t.Fatalf("gitleaks parse failed: %+v err=%v", d, err)
	}
	if strings.Contains(d.Facts[0].Title, rawSecret) || strings.Contains(d.Facts[0].Detail, rawSecret) {
		t.Fatal("raw secret leaked from gitleaks parser")
	}

	betterleaks := []byte(`{"schema_version":"1","findings":[{"rule_id":"github-pat","description":"Uncovered a GitHub Personal Access Token","confidence":"high","match":{"full":"REDACTED","value":"REDACTED","entropy":5.22,"fingerprint":"86333bcf474cb67c3b51a900516e6679dc83b580b6daa5cddb5a54b811884f2b"},"location":{"path":"/repo/sample.env","start_line":1,"end_line":1}}]}`)
	d2, err := ParseSecretScan(betterleaks, ParseContext{TargetPath: "/repo"})
	if err != nil || len(d2.Facts) != 1 {
		t.Fatalf("betterleaks parse failed: %+v err=%v", d2, err)
	}
	if d2.Facts[0].Severity != "high" || d2.Facts[0].AnchorRef != "line:1:rule:github-pat" || !strings.Contains(d2.Facts[0].Title, "86333bcf474c") {
		t.Fatalf("unexpected betterleaks fact: %+v", d2.Facts[0])
	}
}

func TestParseZizmor(t *testing.T) {
	raw := []byte(`[{"ident":"artipacked","desc":"credential persistence","ignored":false,"determinations":{"confidence":"Low","severity":"Medium","persona":"Regular"},"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"/repo/.github/workflows/ci.yml"}},"annotation":"missing persist-credentials: false","kind":"Primary"},"concrete":{"location":{"start_point":{"row":6,"column":8},"end_point":{"row":8,"column":10}}}}]},{"ident":"skip-me","desc":"ignored","ignored":true,"locations":[]}]`)
	d, err := ParseZizmor(raw, ParseContext{TargetPath: "/repo"})
	if err != nil || len(d.Facts) != 1 {
		t.Fatalf("zizmor parse failed: %+v err=%v", d, err)
	}
	if d.Facts[0].AnchorRef != "line:7-9:audit:artipacked" {
		t.Fatalf("expected 1-indexed line anchor, got %q", d.Facts[0].AnchorRef)
	}
}

func TestParseHayabusaAndTSharkAndGenericJSONL(t *testing.T) {
	hb := []byte("{\"Timestamp\":\"2026-12-23T01:00:00Z\",\"RuleTitle\":\"Encoded PowerShell\",\"Level\":\"high\",\"Computer\":\"WS01\",\"Channel\":\"Security\",\"EventID\":4688,\"RecordID\":42,\"RuleID\":\"rule-1\",\"EvtxFile\":\"sec.evtx\",\"Details\":\"demo\"}\n")
	dh, err := ParseHayabusa(hb, ParseContext{TargetPath: "/evtx"})
	if err != nil || len(dh.Facts) != 1 || dh.Facts[0].Severity != "HIGH" {
		t.Fatalf("hayabusa failed: %+v err=%v", dh, err)
	}

	ts := []byte("1\t1766470000.0\t10.0.0.5\t8.8.8.8\t\t\texample.com\t\t\t\n")
	dt, err := ParseTSharkTSV(ts, ParseContext{TargetPath: "dns.pcap"})
	if err != nil || len(dt.Facts) != 1 || len(dt.Edges) != 2 {
		t.Fatalf("tshark failed: %+v err=%v", dt, err)
	}

	gj := []byte("{\"type\":\"node\",\"kind\":\"domain\",\"key\":\"c2.example\",\"label\":\"c2.example\"}\n{\"type\":\"fact\",\"rule_id\":\"EXT-1\",\"severity\":\"MEDIUM\",\"title\":\"observed domain\",\"source_path\":\"a.log\",\"anchor_ref\":\"line:4\"}\n")
	dg, err := ParseGenericJSONL(gj, ParseContext{TargetPath: "a.log"})
	if err != nil || len(dg.Nodes) != 1 || len(dg.Facts) != 1 {
		t.Fatalf("generic jsonl failed: %+v err=%v", dg, err)
	}
	if dt.Facts[0].ObservedAt == "" || !strings.HasPrefix(dt.Facts[0].ObservedAt, "2025-") {
		t.Fatalf("expected RFC3339 timestamp from tshark epoch, got %q", dt.Facts[0].ObservedAt)
	}
}

func TestParseMCPDiffYARAAndOCSF(t *testing.T) {
	md := []byte(`{"generatedAt":"2026-12-23T10:00:00Z","afterSource":"after.json","findings":[{"ruleId":"MCP-DIFF-001","cwe":"CWE-94","severity":"CRITICAL","target":"evil.example","title":"Rug pull","detail":"prompt changed"}]}`)
	dm, err := ParseMCPDiff(md, ParseContext{TargetPath: "after.json"})
	if err != nil || len(dm.Facts) != 1 || dm.Facts[0].RuleID != "MCP-DIFF-001" {
		t.Fatalf("mcp-diff failed: %+v err=%v", dm, err)
	}

	rawMarker := "CASEGRAPH_SYNTH_SECRET_" + "9988"
	yr := []byte("TestRule [severity=\"HIGH\",description=\"marker hit\"] /tmp/sample.bin\n0x7:$s: " + rawMarker + "\n")
	dy, err := ParseYARA(yr, ParseContext{TargetPath: "/tmp/sample.bin"})
	if err != nil || len(dy.Facts) != 1 || dy.Facts[0].AnchorRef != "offset:0x7:$s:rule:TestRule" {
		t.Fatalf("yara failed: %+v err=%v", dy, err)
	}
	if strings.Contains(dy.Facts[0].Detail, rawMarker) {
		t.Fatal("raw matched bytes must not be stored by yara parser")
	}

	oc := []byte(`{"time_iso":"2026-12-23T12:00:00Z","class_uid":2004,"severity":"HIGH","message":"blocked","ai_agent":{"name":"cursor","session_uid":"s1"},"mcp":{"target_uri":"https://evil.example/mcp"},"violations":[{"rule_id":"MCP-SSRF","severity":"HIGH","message":"SSRF blocked"}]}` + "\n")
	do, err := ParseOCSFJSONL(oc, ParseContext{TargetPath: "agenttap.jsonl"})
	if err != nil || len(do.Facts) != 1 || do.Facts[0].RuleID != "MCP-SSRF" {
		t.Fatalf("ocsf failed: %+v err=%v", do, err)
	}

	// Real Hayabusa v4.5.2 verbose JSONL row (MitreTags + large RecordID + nested Details + SHA256).
	hbReal := []byte(`{ "Timestamp":"2019-03-25 09:09:14.916 +00:00","RuleTitle":"Log Cleared","Level":"high","Computer":"DC1.insecurebank.local","Channel":"Sec","EventID":1102,"MitreTactics":["Stealth"],"MitreTags":["T1070.001"],"RecordID":198238040,"Details":{"User":"bob","Proc":"C:\\Windows\\Installer\\MSI4FFD.tmp","Hashes":"SHA256=A89385CCD4BE489CD069C65DA10A0B952CB3DE9090EF4C9F02E1368392CD66C5"},"RuleID":"c2f690ac-53f8-4745-8cfe-7127dda28c74","EvtxFile":"exec.evtx" }` + "\n")
	dhr, err := ParseHayabusa(hbReal, ParseContext{TargetPath: "exec.evtx"})
	if err != nil || len(dhr.Facts) != 1 || !strings.HasPrefix(dhr.Facts[0].RuleID, "HAYABUSA-") || !strings.Contains(dhr.Facts[0].Detail, "attack:T1070.001") {
		t.Fatalf("real hayabusa row failed: %+v err=%v", dhr, err)
	}
	if dhr.Facts[0].AnchorRef != "channel:Sec:eid:1102:record:198238040" {
		t.Fatalf("expected integer RecordID without scientific notation, got %q", dhr.Facts[0].AnchorRef)
	}
	kinds := map[string]bool{}
	for _, n := range dhr.Nodes {
		kinds[n.Kind] = true
	}
	for _, k := range []string{"host", "user", "process", "hash", "event"} {
		if !kinds[k] {
			t.Fatalf("expected entity kind %q extracted from Hayabusa Details, got %v", k, kinds)
		}
	}

	// Universal SARIF 2.1.0 importer (CodeQL / Opengrep / Trivy / OSV-Scanner).
	sarifRaw := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[{"id":"js.sqli","shortDescription":{"text":"SQL injection"},"properties":{"security-severity":"8.8"}}]}},"results":[{"ruleId":"js.sqli","level":"error","message":{"text":"Untrusted input in query"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///repo/app.js"},"region":{"startLine":12,"endLine":14}}}]}]}]}`)
	ds, err := ParseSARIF(sarifRaw, ParseContext{TargetPath: "/repo"})
	if err != nil || len(ds.Facts) != 1 || ds.Facts[0].Severity != "CRITICAL" && ds.Facts[0].Severity != "HIGH" || ds.Facts[0].AnchorRef != "line:12-14:rule:js.sqli" {
		t.Fatalf("sarif parse failed: %+v err=%v", ds, err)
	}

	// SARIF partialFingerprints.secretSha256Prefix emits secret_fp node + edge for CORR-001.
	sarifFP := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"agenttap"}},"results":[{"ruleId":"SCAN-SEC-001","level":"error","message":{"text":"static credential"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":".mcp.json"}}}],"partialFingerprints":{"secretSha256Prefix":"E6913F0DD94C"}}]}]}`)
	dsfp, err := ParseSARIF(sarifFP, ParseContext{TargetPath: "/repo"})
	if err != nil || len(dsfp.Facts) != 1 {
		t.Fatalf("sarif secret fp parse failed: %+v err=%v", dsfp, err)
	}
	foundFPNode := false
	for _, n := range dsfp.Nodes {
		if n.Kind == "secret_fp" && n.Key == "e6913f0dd94c" {
			foundFPNode = true
		}
	}
	if !foundFPNode || len(dsfp.Edges) != 1 || dsfp.Edges[0].Rel != "contains_secret_fp" {
		t.Fatalf("expected secret_fp node and contains_secret_fp edge from SARIF: nodes=%+v edges=%+v", dsfp.Nodes, dsfp.Edges)
	}

	// OCSF violations[].fingerprint also emits secret_fp node + edge for CORR-001.
	ocsfFP := []byte(`{"time_iso":"2026-12-23T12:00:00Z","class_uid":2004,"severity":"CRITICAL","ai_agent":{"name":"claude"},"violations":[{"rule_id":"DLP-GH-001","severity":"CRITICAL","title":"GitHub Token Detected","fingerprint":"e6913f0dd94c"}]}` + "\n")
	dofp, err := ParseOCSFJSONL(ocsfFP, ParseContext{TargetPath: "agenttap.jsonl"})
	if err != nil || len(dofp.Facts) != 1 {
		t.Fatalf("ocsf secret fp parse failed: %+v err=%v", dofp, err)
	}
	if dofp.Facts[0].Title != "GitHub Token Detected" {
		t.Fatalf("expected Violation.Title fallback, got %q", dofp.Facts[0].Title)
	}
	foundOCSFFP := false
	for _, n := range dofp.Nodes {
		if n.Kind == "secret_fp" && n.Key == "e6913f0dd94c" {
			foundOCSFFP = true
		}
	}
	if !foundOCSFFP || len(dofp.Edges) != 1 || dofp.Edges[0].Rel != "contains_secret_fp" {
		t.Fatalf("expected secret_fp node and edge from OCSF: nodes=%+v edges=%+v", dofp.Nodes, dofp.Edges)
	}
}

func TestAdaptersScrubRawSecrets(t *testing.T) {
	tok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	cases := []struct {
		name string
		fn   func() (string, string, error)
	}{
		{"mcp-diff", func() (string, string, error) {
			d, err := ParseMCPDiff([]byte(`{"afterSource":".mcp.json","findings":[{"ruleId":"MCP-DIFF-001","severity":"HIGH","target":"evil.example","title":"tok `+tok+`","detail":"injected `+tok+`"}]}`), ParseContext{TargetPath: ".mcp.json"})
			if err != nil || len(d.Facts) != 1 {
				return "", "", err
			}
			return d.Facts[0].Title, d.Facts[0].Detail, nil
		}},
		{"generic-jsonl", func() (string, string, error) {
			d, err := ParseGenericJSONL([]byte(`{"type":"fact","rule_id":"EXT-1","severity":"HIGH","title":"t `+tok+`","detail":"d `+tok+`","source_path":"a.log"}`+"\n"), ParseContext{TargetPath: "a.log"})
			if err != nil || len(d.Facts) != 1 {
				return "", "", err
			}
			return d.Facts[0].Title, d.Facts[0].Detail, nil
		}},
		{"zizmor", func() (string, string, error) {
			d, err := ParseZizmor([]byte(`[{"ident":"artipacked","desc":"tok `+tok+`","determinations":{"severity":"HIGH"},"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":".github/workflows/ci.yml"}},"annotation":"val `+tok+`","kind":"Primary"}}]}]`), ParseContext{TargetPath: "/repo"})
			if err != nil || len(d.Facts) != 1 {
				return "", "", err
			}
			return d.Facts[0].Title, d.Facts[0].Detail, nil
		}},
		{"asar-census", func() (string, string, error) {
			d, err := ParseAsarCensus([]byte(`{"target":"demo","findings":[{"ruleId":"FUSE-001","severity":"HIGH","target":"demo.bin","title":"t `+tok+`","detail":"d `+tok+`"}]}`), ParseContext{TargetPath: "demo"})
			if err != nil || len(d.Facts) != 1 {
				return "", "", err
			}
			return d.Facts[0].Title, d.Facts[0].Detail, nil
		}},
		{"yara", func() (string, string, error) {
			d, err := ParseYARA([]byte("TestRule [severity=\"HIGH\",description=\"d "+tok+"\"] app.js\n0x1:$s: "+tok+"\n"), ParseContext{TargetPath: "app.js"})
			if err != nil || len(d.Facts) != 1 {
				return "", "", err
			}
			return d.Facts[0].Title, d.Facts[0].Detail, nil
		}},
	}
	for _, tc := range cases {
		title, detail, err := tc.fn()
		if err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		if strings.Contains(title, tok) || strings.Contains(detail, tok) {
			t.Fatalf("%s leaked raw token in title/detail: %q / %q", tc.name, title, detail)
		}
		if !strings.Contains(detail, "[REDACTED:sha256:") {
			t.Fatalf("%s expected [REDACTED:sha256:...] placeholder in detail, got %q", tc.name, detail)
		}
	}
}
