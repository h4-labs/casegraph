package adapters

import "testing"

func FuzzAdapters(f *testing.F) {
	f.Add("secretscan", []byte(`[{"RuleID":"r","File":"a","StartLine":1,"Secret":"abc"}]`))
	f.Add("zizmor", []byte(`[{"ident":"artipacked","desc":"d","locations":[]}]`))
	f.Add("hayabusa", []byte(`{"RuleTitle":"t","Level":"high","EventID":4688}`))
	f.Add("tshark-tsv", []byte("1\t1.0\t10.0.0.1\t1.1.1.1\t\t\texample.com\t\t\t\n"))
	f.Add("casegraph-jsonl", []byte(`{"type":"fact","title":"x","source_path":"a","anchor_ref":"line:1"}`))
	f.Add("agentir-leakcheck", []byte(`{"exposures":[]}`))
	f.Add("agentir-case", []byte(`{"recordsTotal":1,"findings":[{"ruleId":"AGENTIR-RULES-BACKDOOR-001","severity":"CRITICAL","agent":"cursor","file":".cursorrules","title":"t","detail":"d"}]}`))
	f.Add("agentir-case", []byte(`{"wireEventsTotal":2,"discrepancies":[{"ruleId":"RECON-WIRE-SSRF-001","wireRuleId":"MCP-ARG-SSRF-001","severity":"CRITICAL","toolName":"fetch","detail":"http://169.254.169.254/latest/meta-data"}]}`))
	f.Add("asar-census", []byte(`{"target":"a","findings":[]}`))
	f.Add("mcp-diff", []byte(`{"findings":[]}`))
	f.Add("yara", []byte("R1 [severity=\"HIGH\"] a.bin\n0x4:$a: foo\n"))
	f.Add("ocsf-jsonl", []byte(`{"class_uid":2004,"severity":"HIGH","message":"x"}`))
	f.Add("sarif", []byte(`{"version":"2.1.0","runs":[]}`))
	f.Add("suricata-eve", []byte(`{"timestamp":"2026-12-23T12:00:00.000000+0000","flow_id":123,"event_type":"alert","src_ip":"10.0.0.5","dest_ip":"203.0.113.9","alert":{"signature_id":2001,"signature":"test","severity":1}}`))
	f.Add("zeek-jsonl", []byte(`{"ts":1766491200.5,"uid":"C1","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.9","query":"c2.example"}`))
	f.Add("trivy-json", []byte(`{"ArtifactName":"app","Results":[{"Target":"go.sum","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1111","PkgName":"foo","InstalledVersion":"1.0.0","Severity":"HIGH"}]}]}`))
	f.Add("cyclonedx-json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"bom-ref":"a","name":"foo","version":"1.0.0","purl":"pkg:golang/example.com/foo@1.0.0"}]}`))
	f.Add("cloudtrail-json", []byte(`{"Records":[{"eventID":"1","eventTime":"2026-12-23T10:00:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.10","userIdentity":{"arn":"arn:aws:iam::111122223333:user/alice"}}]}`))
	f.Add("nuclei-jsonl", []byte(`{"template-id":"exposed-env","host":"https://app.example","matched-at":"https://app.example/.env","ip":"203.0.113.10","info":{"name":"Exposed .env","severity":"high"}}`))
	f.Add("osv-json", []byte(`{"results":[{"source":{"path":"go.mod","type":"lockfile"},"packages":[{"package":{"name":"golang.org/x/net","version":"0.1.0","ecosystem":"Go"},"vulnerabilities":[{"id":"GHSA-1","aliases":["CVE-2026-9999"],"summary":"test"}]}]}]}`))
	f.Add("velociraptor-jsonl", []byte(`{"_Source":"Windows.Sys.Pslist","Fqdn":"HOST1","Exe":"C:\\Windows\\cmd.exe","CommandLine":"cmd /c whoami","Timestamp":"2026-12-23T10:01:00Z"}`))
	f.Add("bundletrace-json", []byte(`{"schema_version":"1.0.0","target":"app.asar","artifact_kind":"electron-asar","components":[{"name":"axios","version":"1.6.0","purl":"pkg:npm/axios@1.6.0"}],"external_services":[{"host":"api.example.com","scheme":"https","category":"api"}],"findings":[{"rule_id":"BT-CVE-001","severity":"high","file":"package.json","line":1,"snippet":"axios@1.6.0 (fixed >= 1.7.4)","title":"t"}]}`))
	f.Add("grype-json", []byte(`{"matches":[{"vulnerability":{"id":"GHSA-1","severity":"High","fix":{"versions":["1.2.0"]}},"relatedVulnerabilities":[{"id":"CVE-2026-5555"}],"artifact":{"name":"foo","version":"1.0.0","type":"npm","purl":"pkg:npm/foo@1.0.0","locations":[{"path":"package-lock.json"}]}}],"descriptor":{"name":"grype"}}`))
	f.Add("spdx-json", []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"demo","packages":[{"SPDXID":"SPDXRef-A","name":"foo","versionInfo":"1.0.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/foo@1.0.0"}]}],"relationships":[]}`))
	f.Add("k8s-audit-jsonl", []byte(`{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"a1","verb":"create","requestReceivedTimestamp":"2026-12-26T10:00:00Z","user":{"username":"alice"},"sourceIPs":["203.0.113.9"],"objectRef":{"resource":"pods","namespace":"default","name":"p","subresource":"exec"}}`))

	f.Fuzz(func(t *testing.T, parserID string, data []byte) {
		switch parserID {
		case "secretscan", "zizmor", "hayabusa", "tshark-tsv", "casegraph-jsonl", "agentir-leakcheck", "agentir-case", "asar-census", "bundletrace-json", "mcp-diff", "yara", "ocsf-jsonl", "sarif", "suricata-eve", "zeek-jsonl", "trivy-json", "grype-json", "cyclonedx-json", "spdx-json", "cloudtrail-json", "k8s-audit-jsonl", "nuclei-jsonl", "osv-json", "velociraptor-jsonl":
			_, _ = Parse(parserID, data, ParseContext{TargetPath: "fuzz"})
		}
	})
}
