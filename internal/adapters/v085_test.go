package adapters

import (
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestExtractMCPDomainAndAgentIRAndAsarFP(t *testing.T) {
	cases := []struct {
		target, after, want string
	}{
		{"server.py", "", ""},
		{"io.github.foo/bar", "", ""},
		{"io.github.foo/bar", "https://MCP.Example.ORG/sse", "mcp.example.org"},
		{"io.github.foo/bar", "sse http://api.example.net:8080/mcp", "api.example.net"},
		{"api.example.com", "", "api.example.com"},
		{"config.json", "", ""},
		{"notes.md", "", ""},
		{"", "wss://ws.example.org/mcp", "ws.example.org"},
	}
	for _, tc := range cases {
		if got := extractMCPDomain(tc.target, tc.after); got != tc.want {
			t.Errorf("extractMCPDomain(%q, %q) = %q, want %q", tc.target, tc.after, got, tc.want)
		}
	}

	// mcp-diff adapter must not create a domain node for server.py.
	md, err := ParseMCPDiff([]byte(`{
		"afterSource": "after.json",
		"findings": [
			{"ruleId": "MCP-DIFF-006", "severity": "HIGH", "target": "server.py", "title": "cmd changed", "after": "python3 server.py"},
			{"ruleId": "MCP-DIFF-002", "severity": "HIGH", "target": "io.example/srv", "title": "downgrade", "before": "streamable-http https://srv.example.org/mcp", "after": "sse http://srv.example.org/mcp"}
		]
	}`), ParseContext{TargetPath: "after.json"})
	if err != nil {
		t.Fatal(err)
	}
	var domains []string
	for _, n := range md.Nodes {
		if n.Kind == "domain" {
			domains = append(domains, n.Key)
		}
	}
	if len(domains) != 1 || domains[0] != "srv.example.org" {
		t.Fatalf("unexpected domain nodes from mcp-diff: %v", domains)
	}

	// agentir PermissiveRules must emit AGENTIR-PERMISSIVE-RULE facts.
	ag, err := ParseAgentIRLeakcheck([]byte(`{
		"rootPath": "/tmp/home",
		"permissiveRules": ["Bash(*)", "WebFetch(*)"],
		"exposures": [{
			"kind": "github_pat", "severity": "CRITICAL", "fingerprint": "1abd370979ca",
			"agent": "claude-code", "layer": "HISTORY_JSONL", "sourceFile": ".claude/history.jsonl"
		}]
	}`), ParseContext{TargetPath: "agentir.json"})
	if err != nil {
		t.Fatal(err)
	}
	permCount := 0
	for _, f := range ag.Facts {
		if f.RuleID == "AGENTIR-PERMISSIVE-RULE" {
			permCount++
		}
	}
	if permCount != 2 {
		t.Fatalf("expected 2 AGENTIR-PERMISSIVE-RULE facts, got %d", permCount)
	}

	// asar-census secret fingerprint must join cleanly as secret_fp node + edge.
	ac, err := ParseAsarCensus([]byte(`{
		"target": "app",
		"findings": [{
			"ruleId": "ASAR-007", "severity": "CRITICAL", "target": "app.asar",
			"title": "Hardcoded token", "fingerprint": "1abd370979ca"
		}]
	}`), ParseContext{TargetPath: "asar.json"})
	if err != nil {
		t.Fatal(err)
	}
	var gotNode, gotEdge bool
	for _, n := range ac.Nodes {
		if n.Kind == "secret_fp" && n.Key == "1abd370979ca" {
			gotNode = true
		}
	}
	for _, e := range ac.Edges {
		if e.Rel == "contains_secret_fp" && e.DstKind == "secret_fp" && e.DstKey == "1abd370979ca" {
			gotEdge = true
		}
	}
	if !gotNode || !gotEdge {
		t.Fatalf("expected asar-census secret_fp node and edge, got node=%v edge=%v", gotNode, gotEdge)
	}
	var foundLink bool
	for _, lr := range ac.Facts[0].Links {
		if lr == (store.NodeRef{Kind: "secret_fp", Key: "1abd370979ca", Role: "credential_fp"}) {
			foundLink = true
		}
	}
	if !foundLink {
		t.Fatalf("expected credential_fp link on ASAR-007 fact, got %+v", ac.Facts[0].Links)
	}
}
