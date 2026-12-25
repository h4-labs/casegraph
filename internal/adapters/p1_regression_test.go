package adapters

import (
	"strings"
	"testing"
)

func TestAdapters_P1PrecisionFixes(t *testing.T) {
	// 1. Hayabusa uint64 RecordID preserved without float64 rounding.
	hRaw := []byte(`{"Timestamp":"2026-12-24T12:00:00Z","RuleTitle":"Test","Level":"high","Computer":"HOST-A","Channel":"Security","EventID":4624,"RecordID":9007199254740993,"RuleID":"r1"}`)
	hd, err := ParseHayabusa(hRaw, ParseContext{TargetPath: "h.jsonl"})
	if err != nil || len(hd.Facts) != 1 || !strings.Contains(hd.Facts[0].AnchorRef, "9007199254740993") {
		t.Fatalf("hayabusa lost uint64 RecordID precision: err=%v facts=%+v", err, hd.Facts)
	}

	// 2. Suricata uint64 flow_id preserved without float64 rounding.
	sRaw := []byte(`{"timestamp":"2026-12-24T12:00:00+0000","flow_id":9007199254740995,"event_type":"alert","src_ip":"10.0.0.1","dest_ip":"93.184.216.34","alert":{"signature_id":1001,"signature":"ET Test","severity":1}}`)
	sd, err := ParseSuricataEVE(sRaw, ParseContext{TargetPath: "eve.json"})
	if err != nil || len(sd.Facts) != 1 || !strings.Contains(sd.Facts[0].AnchorRef, "9007199254740995") {
		t.Fatalf("suricata lost uint64 flow_id precision: err=%v facts=%+v", err, sd.Facts)
	}

	// 3. SARIF numeric security-severity and Windows file:///C:/ URI.
	sarifRaw := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Scanner","rules":[{"id":"R1","properties":{"security-severity":9.5}}]}},"results":[{"ruleId":"R1","message":{"text":"bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///C:/repo/app%20dir/main.go"}}}]}]}]}`)
	sard, err := ParseSARIF(sarifRaw, ParseContext{})
	if err != nil || len(sard.Facts) != 1 {
		t.Fatalf("sarif parse failed: err=%v facts=%+v", err, sard.Facts)
	}
	if sard.Facts[0].Severity != "CRITICAL" {
		t.Fatalf("expected CRITICAL from numeric security-severity 9.5, got %s", sard.Facts[0].Severity)
	}
	if !strings.Contains(sard.Facts[0].SourcePath, "app dir/main.go") || strings.HasPrefix(sard.Facts[0].SourcePath, "/C:") {
		t.Fatalf("unexpected Windows SARIF SourcePath: %q", sard.Facts[0].SourcePath)
	}

	// 4. Nuclei IPv6 host preserved without truncating at last colon.
	if h := extractNucleiHost("2001:db8::1"); h != "2001:db8::1" {
		t.Fatalf("expected intact IPv6 host, got %q", h)
	}
	if h := extractNucleiHost("[2001:db8::1]:8443/path"); h != "2001:db8::1" {
		t.Fatalf("expected IPv6 host without port/path, got %q", h)
	}

	// 5. Velociraptor normalizes keys lowercase and avoids "-encoding" false positive.
	vRaw := []byte(`{"_Source":"Generic.Client.Info","Fqdn":"WIN-DC01.CORP","Username":"CORP\\Alice","Exe":"C:\\Windows\\System32\\cmd.exe","CommandLine":"python app.py --utf-encoding utf8"}`)
	vd, err := ParseVelociraptorJSONL(vRaw, ParseContext{TargetPath: "v.jsonl"})
	if err != nil || len(vd.Facts) != 1 {
		t.Fatalf("velociraptor parse failed: err=%v facts=%+v", err, vd.Facts)
	}
	if vd.Facts[0].Severity == "HIGH" || vd.Facts[0].Severity == "CRITICAL" {
		t.Fatalf("expected no HIGH/CRITICAL false positive on --utf-encoding, got %s", vd.Facts[0].Severity)
	}
	sawLowerHost := false
	for _, n := range vd.Nodes {
		if n.Kind == "host" && n.Key == "win-dc01.corp" {
			sawLowerHost = true
		}
	}
	if !sawLowerHost {
		t.Fatalf("expected lowercased host node win-dc01.corp, got %+v", vd.Nodes)
	}

	// 6. mcp-diff adapter must not emit reverse-DNS server name as domain node.
	if d := extractMCPDomain("io.github.owner/pkg", "npx -y pkg"); d != "" {
		t.Fatalf("expected empty domain for reverse-DNS MCP name, got %q", d)
	}
	if d := extractMCPDomain("io.github.owner/pkg", "streamable-http https://api.example.com/mcp"); d != "api.example.com" {
		t.Fatalf("expected api.example.com from URL, got %q", d)
	}

	// 7. Trivy %40 and OSV @ produce identical canonical package keys.
	tk := canonicalPackageKey("pkg:npm/%40modelcontextprotocol/sdk@1.0.0", "", "")
	ok := osvToPURL("npm", "@modelcontextprotocol/sdk", "1.0.0")
	if tk != ok {
		t.Fatalf("PURL mismatch: trivy=%q osv=%q", tk, ok)
	}
}
