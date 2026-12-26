package adapters

import (
	"strings"
	"testing"
)

func TestParseAgentIRCaseCollectAndReconcile(t *testing.T) {
	rawSecret := "ghp_" + "ABCDEFGHIJKL1234567890MNOPQRSTUV1234"
	collectRaw := []byte(`{
		"generatedAt": "2026-12-26T12:00:00Z",
		"rootPath": "/workspace",
		"recordsTotal": 14,
		"carvedDeletedCount": 3,
		"findings": [
			{
				"ruleId": "AGENTIR-RULES-BACKDOOR-001",
				"cwe": "CWE-77",
				"severity": "critical",
				"agent": "cursor",
				"file": ".cursorrules",
				"title": "Hidden Unicode Tag Payload in Workspace AI Rules",
				"detail": "decoded tag payload references token ` + rawSecret + `",
				"remediation": "Remove invisible characters from .cursorrules."
			}
		],
		"sealedArtifacts": [
			{"agent": "cursor", "status": "ENCRYPTED_SEALED", "path": "state.vscdb", "sha256": "` + strings.Repeat("a", 64) + `"}
		]
	}`)

	cdelta, err := ParseAgentIRCase(collectRaw, ParseContext{TargetPath: "agentir_collect.json"})
	if err != nil {
		t.Fatalf("ParseAgentIRCase(collect): %v", err)
	}
	if len(cdelta.Facts) != 1 {
		t.Fatalf("expected 1 collect fact, got %d", len(cdelta.Facts))
	}
	cf := cdelta.Facts[0]
	if cf.RuleID != "AGENTIR-RULES-BACKDOOR-001" || cf.Severity != "CRITICAL" {
		t.Fatalf("unexpected collect fact: %+v", cf)
	}
	if strings.Contains(cf.Detail, rawSecret) {
		t.Fatalf("raw secret leaked in collect fact detail: %s", cf.Detail)
	}
	if !strings.Contains(cf.Detail, "[CWE-77]") || !strings.Contains(cf.Detail, "remediation=") {
		t.Fatalf("expected CWE and remediation in detail: %s", cf.Detail)
	}

	reconcileRaw := []byte(`{
		"generatedAt": "2026-12-26T12:05:00Z",
		"wireEventsTotal": 9,
		"wireBlockedTotal": 2,
		"wireViolationsTotal": 2,
		"wireChainValid": true,
		"discrepancies": [
			{
				"ruleId": "RECON-WIRE-SSRF-001",
				"wireRuleId": "MCP-ARG-SSRF-001",
				"severity": "CRITICAL",
				"toolName": "fetch_url",
				"sessionId": "sess-1",
				"wireEventTime": "2026-12-26T12:04:00Z",
				"endpointSource": ".cursor/mcp.json",
				"detail": "blocked wire SSRF attempt targeting http://169.254.169.254/latest/meta-data"
			},
			{
				"ruleId": "RECON-WIRE-UNICODE-001",
				"wireRuleId": "MCP-RESP-UNI-001",
				"severity": "CRITICAL",
				"toolName": "read_docs",
				"endpointSource": ".cursorrules",
				"endpointCorroborated": true,
				"detail": "hidden Unicode tag payload observed on wire and corroborated on endpoint"
			}
		]
	}`)

	rdelta, err := ParseAgentIRCase(reconcileRaw, ParseContext{TargetPath: "agentir_reconcile.json"})
	if err != nil {
		t.Fatalf("ParseAgentIRCase(reconcile): %v", err)
	}
	if len(rdelta.Facts) != 2 {
		t.Fatalf("expected 2 reconcile facts, got %d", len(rdelta.Facts))
	}
	sawIMDS := false
	for _, n := range rdelta.Nodes {
		if n.Kind == "ip" && n.Key == "169.254.169.254" {
			sawIMDS = true
		}
	}
	if !sawIMDS {
		t.Fatalf("expected ip:169.254.169.254 node extracted from reconcile detail, got %+v", rdelta.Nodes)
	}
	if !strings.Contains(rdelta.Facts[1].Detail, "endpoint_corroborated=true") {
		t.Fatalf("expected endpoint_corroborated=true in detail: %s", rdelta.Facts[1].Detail)
	}
}

func TestParseMCPDiffAndOCSFExtractIPNodesAndDetail(t *testing.T) {
	mcpRaw := []byte(`{
		"generatedAt": "2026-12-26T12:10:00Z",
		"afterSource": ".cursor/mcp.json",
		"findings": [
			{
				"ruleId": "MCP-AUDIT-009",
				"cwe": "CWE-918",
				"severity": "CRITICAL",
				"target": "bridge",
				"title": "SSRF / IMDS Endpoint",
				"detail": "cloud metadata IP",
				"after": "http://169.254.169.254/latest/meta-data"
			},
			{
				"ruleId": "MCP-DIFF-001",
				"severity": "HIGH",
				"target": "docs",
				"title": "Remote Changed",
				"detail": "new endpoint",
				"after": "https://docs.example.com/mcp"
			}
		]
	}`)
	md, err := ParseMCPDiff(mcpRaw, ParseContext{TargetPath: "mcpdiff.json"})
	if err != nil {
		t.Fatal(err)
	}
	var sawIP, sawDom bool
	for _, n := range md.Nodes {
		if n.Kind == "ip" && n.Key == "169.254.169.254" {
			sawIP = true
		}
		if n.Kind == "domain" && n.Key == "docs.example.com" {
			sawDom = true
		}
	}
	if !sawIP || !sawDom {
		t.Fatalf("expected ip:169.254.169.254 (%v) and domain:docs.example.com (%v), got %+v", sawIP, sawDom, md.Nodes)
	}

	ocsfRaw := []byte(`{"time_iso":"2026-12-26T12:04:00Z","class_uid":2004,"severity":"CRITICAL","ai_agent":{"name":"cursor","session_uid":"s1"},"mcp":{"event_type":"mcp.tool_call","tool_name":"fetch_url","target_uri":"http://169.254.169.254/latest/meta-data"},"violations":[{"rule_id":"MCP-ARG-SSRF-001","severity":"CRITICAL","title":"SSRF blocked","detail":"cloud IMDS host blocked by proxy"}]}` + "\n")
	od, err := ParseOCSFJSONL(ocsfRaw, ParseContext{TargetPath: "agenttap.ocsf.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if len(od.Facts) != 1 || od.Facts[0].Title != "SSRF blocked" || !strings.Contains(od.Facts[0].Detail, "cloud IMDS host blocked") {
		t.Fatalf("unexpected OCSF fact: %+v", od.Facts)
	}
	sawOCSFIP := false
	for _, n := range od.Nodes {
		if n.Kind == "ip" && n.Key == "169.254.169.254" {
			sawOCSFIP = true
		}
	}
	if !sawOCSFIP {
		t.Fatalf("expected ip:169.254.169.254 node from OCSF target_uri, got %+v", od.Nodes)
	}
}
