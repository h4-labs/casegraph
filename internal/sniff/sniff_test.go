package sniff

import "testing"

func TestDetectFormatsByContent(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
		want string
	}{
		{"sarif", "weird.txt", `{"version":"2.1.0","runs":[]}`, "sarif"},
		{"cyclonedx", "bom.bin", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`, "cyclonedx-json"},
		{"trivy", "out.json", `{"ArtifactName":"demo","Results":[]}`, "trivy-json"},
		{"betterleaks", "scan.json", `{"schema_version":"1","findings":[]}`, "secretscan"},
		{"gitleaks", "gl.json", `[{"RuleID":"r","File":"a","StartLine":1}]`, "secretscan"},
		{"zizmor", "zz.json", `[{"ident":"artipacked","locations":[]}]`, "zizmor"},
		{"agentir", "ag.json", `{"rulesLoaded":237,"exposures":[]}`, "agentir-leakcheck"},
		{"agentir-root", "ag2.json", `{"rootPath":".","exposures":[]}`, "agentir-leakcheck"},
		{"agentir-collect", "acoll.json", `{"recordsTotal":12,"carvedDeletedCount":2,"findings":[{"ruleId":"AGENTIR-RULES-BACKDOOR-001"}]}`, "agentir-case"},
		{"agentir-reconcile", "arec.json", `{"wireEventsTotal":5,"discrepancies":[{"ruleId":"RECON-WIRE-SSRF-001"}]}`, "agentir-case"},
		{"asar-census", "ac.json", `{"target":"app","findings":[]}`, "asar-census"},
		{"bundletrace-truncated", "bt.json", `{"schema_version":"1.0.0","tool":{"name":"bundletrace","version":"0.4.0"},"artifact_kind":"electron-asar","components":[`, "bundletrace-json"},
		{"mcp-diff", "md.json", `{"summary":{},"findings":[]}`, "mcp-diff"},
		{"mcp-diff-real", "md2.json", `{"afterSource":"after.json","findings":[{"ruleId":"MCP-DIFF-001"}]}`, "mcp-diff"},
		{"mcp-diff-ruleid", "md3.json", `{"findings":[{"ruleId":"MCP-DIFF-002"}]}`, "mcp-diff"},
		{"mcp-audit-ruleid", "md4.json", `{"findings":[{"ruleId":"MCP-AUDIT-009"}]}`, "mcp-diff"},
		{"hayabusa", "hb.log", `{"RuleTitle":"Test","Level":"high","EventID":4688}`, "hayabusa"},
		{"suricata", "ids.log", `{"timestamp":"2026-12-23T12:00:00+0000","event_type":"alert"}`, "suricata-eve"},
		{"zeek", "conn.log", `{"ts":1766491200.5,"uid":"C1","id.orig_h":"10.0.0.1"}`, "zeek-jsonl"},
		{"ocsf", "events.log", `{"class_uid":2004,"severity":"HIGH"}`, "ocsf-jsonl"},
		{"yara", "hits.txt", "RuleA [severity=\"HIGH\"] a.bin\n0x4:$s: foo\n", "yara"},
		{"tshark", "cap.tsv", "1\t1766491200.123\t10.0.0.1\t1.1.1.1\t\t\texample.com\n", "tshark-tsv"},
		{"cloudtrail-env", "ct.dat", `{"Records":[{"eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging"}]}`, "cloudtrail-json"},
		{"cloudtrail-jsonl", "ct.log", `{"eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","userIdentity":{"type":"IAMUser"}}`, "cloudtrail-json"},
		{"nuclei", "n.log", `{"template-id":"exposed-env","info":{"name":"Env","severity":"high"}}`, "nuclei-jsonl"},
		{"osv", "o.bin", `{"results":[{"source":{"path":"go.mod"},"packages":[]}]}`, "osv-json"},
		{"grype", "g.dat", `{"matches":[],"descriptor":{"name":"grype"}}`, "grype-json"},
		{"spdx", "s.json", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[]}`, "spdx-json"},
		{"k8s-audit-list", "k.json", `{"apiVersion":"audit.k8s.io/v1","kind":"EventList","items":[]}`, "k8s-audit-jsonl"},
		{"k8s-audit-jsonl", "k.log", `{"auditID":"1","verb":"create","objectRef":{"resource":"pods"}}`, "k8s-audit-jsonl"},
		{"velociraptor", "v.log", `{"_Source":"Windows.Sys.Pslist","Fqdn":"HOST1"}`, "velociraptor-jsonl"},
	}
	for _, tc := range cases {
		res := Detect(tc.path, []byte(tc.body))
		if res.Kind != "report" || res.ParserID != tc.want {
			t.Fatalf("%s: expected report/%s, got %+v", tc.name, tc.want, res)
		}
	}

	if ev := Detect("sample.dat", []byte("ElfFile\x00rest")); ev.Kind != "evidence" || ev.Format != "evtx" {
		t.Fatalf("expected EVTX magic detection, got %+v", ev)
	}
	if ev := Detect("foo.db", []byte("SQLite format 3\x00rest")); ev.Kind != "evidence" || ev.Format != "sqlite" {
		t.Fatalf("expected SQLite magic detection, got %+v", ev)
	}
	if ev := Detect(".github/workflows/ci.yml", []byte("name: ci\non: push\n")); ev.Kind != "evidence" || ev.Format != "workflow" {
		t.Fatalf("expected relative workflow detection, got %+v", ev)
	}
}

func FuzzSniff(f *testing.F) {
	f.Add("a.json", []byte(`{"version":"2.1.0","runs":[]}`))
	f.Add("b.log", []byte(`{"ts":1.0,"uid":"x"}`))
	f.Add("c.evtx", []byte("ElfFile\x00\x00\x00"))
	f.Add("d.txt", []byte("R1 [a=\"b\"] f\n0x0:$s: x\n"))
	f.Fuzz(func(t *testing.T, p string, data []byte) {
		_ = Detect(p, data)
	})
}
