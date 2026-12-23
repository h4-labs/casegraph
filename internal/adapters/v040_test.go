package adapters

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

func TestSuricataAndZeekParsers(t *testing.T) {
	sha := strings.Repeat("a", 64)
	eve := strings.Join([]string{
		`{"timestamp":"2026-12-23T12:00:00.123456+0000","flow_id":999000111,"event_type":"alert","src_ip":"10.0.0.5","src_port":51234,"dest_ip":"203.0.113.42","dest_port":443,"proto":"TCP","tls":{"sni":"bad.example."},"alert":{"action":"allowed","signature_id":2049999,"signature":"ET MALWARE Test Beacon","category":"A Network Trojan","severity":1}}`,
		`{"timestamp":"2026-12-23T12:00:01+0000","flow_id":999000112,"event_type":"fileinfo","src_ip":"203.0.113.42","dest_ip":"10.0.0.5","fileinfo":{"filename":"/drop.bin","sha256":"` + sha + `","size":1024}}`,
		`{"timestamp":"2026-12-23T12:00:02+0000","flow_id":999000113,"event_type":"dns","src_ip":"10.0.0.5","dest_ip":"1.1.1.1","dns":{"rrname":"bad.example.","rrtype":"A"}}`,
	}, "\n")
	d, err := ParseSuricataEVE([]byte(eve), ParseContext{TargetPath: "eve.json"})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Facts) != 3 {
		t.Fatalf("expected 3 suricata facts, got %d", len(d.Facts))
	}
	if d.Facts[0].RuleID != "SURICATA-ALERT-2049999" || d.Facts[0].Severity != "HIGH" {
		t.Fatalf("unexpected alert fact: %+v", d.Facts[0])
	}
	if d.Facts[0].ObservedAt != "2026-12-23T12:00:00.123456+00:00" {
		t.Fatalf("timestamp offset not normalized: %s", d.Facts[0].ObservedAt)
	}

	zeek := strings.Join([]string{
		`{"ts":1766491200.25,"uid":"CZ1","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.42","query":"bad.example.","qtype_name":"A","rcode_name":"NOERROR"}`,
		`{"ts":1766491201.0,"uid":"CZ2","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.42","note":"Malware::C2_Beacon","msg":"beacon pattern"}`,
		`{"ts":1766491202.0,"fuid":"FZ1","tx_hosts":["203.0.113.42"],"rx_hosts":["10.0.0.5"],"sha256":"` + sha + `","mime_type":"application/octet-stream"}`,
	}, "\n")
	zd, err := ParseZeekJSONL([]byte(zeek), ParseContext{TargetPath: "zeek.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if len(zd.Facts) != 3 {
		t.Fatalf("expected 3 zeek facts, got %d", len(zd.Facts))
	}
	if zd.Facts[1].RuleID != "ZEEK-NOTICE" || zd.Facts[1].Severity != "HIGH" {
		t.Fatalf("unexpected zeek notice: %+v", zd.Facts[1])
	}
}

func TestTrivyAndCycloneDXParsersAndZeroRawSecrets(t *testing.T) {
	// Split fake credential at runtime to avoid static secret scanners.
	fakeTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
	trivyRaw := `{
		"ArtifactName": "demo-app",
		"Results": [{
			"Target": "package-lock.json",
			"Type": "npm",
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2026-4242",
				"PkgID": "hono@4.0.0",
				"PkgName": "hono",
				"InstalledVersion": "4.0.0",
				"FixedVersion": "4.0.9",
				"Severity": "CRITICAL",
				"Title": "Route bypass",
				"PkgIdentifier": {"PURL": "pkg:npm/hono@4.0.0?checksum=abc"}
			}],
			"Secrets": [{
				"RuleID": "github-pat",
				"Category": "GitHub",
				"Severity": "HIGH",
				"Title": "GitHub Token",
				"StartLine": 4,
				"EndLine": 4,
				"Match": "` + fakeTok + `"
			}],
			"Misconfigurations": [{
				"ID": "DS002",
				"Title": "Root user",
				"Message": "Container runs as root",
				"Severity": "HIGH",
				"CauseMetadata": {"StartLine": 1}
			}]
		}]
	}`
	td, err := ParseTrivyJSON([]byte(trivyRaw), ParseContext{TargetPath: "trivy.json"})
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Facts) != 3 {
		t.Fatalf("expected 3 trivy facts, got %d", len(td.Facts))
	}
	wantFP := redact.Fingerprint12(fakeTok)
	for _, f := range td.Facts {
		if strings.Contains(f.Title, fakeTok) || strings.Contains(f.Detail, fakeTok) || strings.Contains(f.AnchorRef, fakeTok) {
			t.Fatalf("raw secret leaked into trivy fact: %+v", f)
		}
	}
	if !strings.Contains(td.Facts[1].Title, wantFP) {
		t.Fatalf("expected canonical 12-hex fp %s in secret fact, got %s", wantFP, td.Facts[1].Title)
	}

	cdx := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{"bom-ref": "app", "type": "application", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0"},
			{"bom-ref": "dep-hono", "type": "library", "name": "hono", "version": "4.0.0", "purl": "pkg:npm/hono@4.0.0"}
		],
		"dependencies": [{"ref": "app", "dependsOn": ["dep-hono"]}],
		"vulnerabilities": [{"id": "CVE-2026-4242", "description": "bypass", "ratings": [{"severity": "critical"}], "affects": [{"ref": "dep-hono"}]}]
	}`
	cd, err := ParseCycloneDXJSON([]byte(cdx), ParseContext{TargetPath: "sbom.cdx.json"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cd.Facts) != 3 || len(cd.Edges) != 2 {
		t.Fatalf("unexpected cyclonedx delta: facts=%d edges=%d", len(cd.Facts), len(cd.Edges))
	}
	// Verify canonical package key matches Trivy (PURL query stripped).
	foundMatch := false
	for _, n := range td.Nodes {
		if n.Kind == "package" && n.Key == "pkg:npm/hono@4.0.0" {
			foundMatch = true
		}
	}
	if !foundMatch {
		t.Fatalf("trivy PURL was not canonicalized without qualifiers: %+v", td.Nodes)
	}

	// Regression: Opengrep/Semgrep SARIF puts level on rules[].defaultConfiguration.level.
	og := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[{"id":"r1","defaultConfiguration":{"level":"error"},"shortDescription":{"text":"eval sink"}}]}},"results":[{"ruleId":"r1","message":{"text":"bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/app.js"},"region":{"startLine":3}}}]}]}]}`
	ogd, err := ParseSARIF([]byte(og), ParseContext{TargetPath: "og.sarif.json"})
	if err != nil || len(ogd.Facts) != 1 || ogd.Facts[0].Severity != "HIGH" {
		t.Fatalf("expected SARIF defaultConfiguration.level=error -> HIGH, got %+v err=%v", ogd.Facts, err)
	}

	// Regression: YARA links known file SHA-256 so CORR-008 joins host + IDS/Zeek telemetry.
	fsha := strings.Repeat("e", 64)
	yd, err := ParseYARA([]byte("TestRule [severity=\"HIGH\" description=\"d\"] /tmp/a.js\n0x4:$s: secret\n"), ParseContext{
		TargetPath:  "/tmp/a.js",
		KnownHashes: map[string]string{"/tmp/a.js": fsha},
	})
	if err != nil || len(yd.Edges) != 1 || yd.Edges[0].Rel != "has_sha256" || yd.Edges[0].DstKey != fsha {
		t.Fatalf("expected YARA hash link/edge, got nodes=%+v edges=%+v err=%v", yd.Nodes, yd.Edges, err)
	}

	// Persist all new v0.4.0 adapter deltas into a real SQLite DB to catch CHECK mismatches.
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "v040.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c, err := st.CreateOrGetCase(ctx, "v040", "/ev", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, delta := range map[string]store.GraphDelta{"trivy-json": td, "cyclonedx-json": cd} {
		runID, err := st.RecordSkillRun(ctx, store.SkillRun{CaseID: c.ID, SkillID: name, TargetPath: "/ev", Status: "FINDINGS"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := st.ApplyDelta(ctx, c.ID, runID, delta); err != nil {
			t.Fatalf("SQLite rejected %s delta: %v", name, err)
		}
	}
}
