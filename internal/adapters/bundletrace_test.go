package adapters

import (
	"strings"
	"testing"
)

func TestParseBundletraceJSON(t *testing.T) {
	raw := []byte(`{
		"schema_version": "1.0.0",
		"tool": {"name": "bundletrace", "version": "0.4.0", "engine": "oxc-0.164.0"},
		"generated_at": "2026-12-26T00:00:00Z",
		"target": "app.asar",
		"artifact_kind": "electron-asar",
		"target_digest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"bundlers": ["webpack"],
		"native_binaries": ["addon.node (pe, sig=missing)"],
		"components": [{"name": "axios", "version": "1.6.0", "purl": "pkg:npm/axios@1.6.0", "source": "manifest", "file": "package.json"}],
		"external_services": [{"host": "api.openai.com", "scheme": "https", "category": "ai-provider", "endpoint_count": 2}],
		"findings": [{
			"rule_id": "BT-CVE-001",
			"title": "Known vulnerable package version",
			"severity": "high",
			"cwe": "CWE-918",
			"file": "package.json",
			"line": 1,
			"snippet": "axios@1.6.0 (fixed >= 1.7.4)",
			"message": "axios SSRF range matched",
			"remediation": "Upgrade axios >= 1.7.4"
		}]
	}`)

	delta, err := ParseBundletraceJSON(raw, ParseContext{TargetPath: "app.asar"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(delta.Facts) != 1 {
		t.Fatalf("expected 1 fact, got %d", len(delta.Facts))
	}
	if delta.Facts[0].Severity != "HIGH" || delta.Facts[0].RuleID != "BT-CVE-001" {
		t.Fatalf("unexpected fact: %+v", delta.Facts[0])
	}
	var sawApp, sawDomain, sawPkg bool
	for _, n := range delta.Nodes {
		switch {
		case n.Kind == "electron_app" && strings.HasSuffix(n.Key, "app.asar"):
			sawApp = true
		case n.Kind == "domain" && n.Key == "api.openai.com":
			sawDomain = true
		case n.Kind == "package" && n.Key == "pkg:npm/axios@1.6.0":
			sawPkg = true
		}
	}
	if !sawApp || !sawDomain || !sawPkg {
		t.Fatalf("missing expected nodes app=%v domain=%v pkg=%v", sawApp, sawDomain, sawPkg)
	}
}

func TestAsarCensusLinksToBundletraceAsar(t *testing.T) {
	ac, err := ParseAsarCensus([]byte(`{
		"target": "acme/desktop",
		"binaryPath": "acme-desktop",
		"asarPath": "app.asar",
		"findings": [{"ruleId":"FUSE-001","severity":"HIGH","target":"acme-desktop","title":"RunAsNode"}]
	}`), ParseContext{TargetPath: "app.asar"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var linked bool
	for _, e := range ac.Edges {
		if e.Rel == "loads_asar" && e.SrcKind == "electron_app" && e.DstKind == "electron_app" && strings.HasSuffix(e.DstKey, "app.asar") {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("expected loads_asar edge to app.asar, got %+v", ac.Edges)
	}
}
