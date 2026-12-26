package attack

import "testing"

func TestMapFact(t *testing.T) {
	t1 := MapFact("AGENTIR-ANTHROPIC_API_KEY", "Exposed key", "deleted_or_sidecar=true")
	if len(t1) != 2 || t1[0].ID != "T1552.001" || t1[1].ID != "T1070" {
		t.Fatalf("unexpected mapping for deleted agentir key: %+v", t1)
	}
	t1live := MapFact("AGENTIR-GITHUB_PAT", "Exposed key in LIVE_TEXT", "deleted_or_sidecar=false")
	if len(t1live) != 1 || t1live[0].ID != "T1552.001" {
		t.Fatalf("LIVE_TEXT key must not trigger T1070: %+v", t1live)
	}
	t2 := MapFact("ZIZMOR-TEMPLATE-INJECTION", "template-injection", "")
	if len(t2) != 2 || t2[0].ID != "T1195.002" || t2[1].ID != "T1059" {
		t.Fatalf("unexpected mapping for zizmor template injection: %+v", t2)
	}
	t3 := MapFact("NET-DNS", "DNS observed: beacon.example", "")
	if len(t3) != 1 || t3[0].ID != "T1071.004" {
		t.Fatalf("unexpected mapping for NET-DNS: %+v", t3)
	}
	// Ensure prose words like "ApacheBench command line utility" inside Details do not trigger T1059.
	t4 := MapFact("HAYABUSA-8D1487F1", "Proc Exec (Non-Exe Filetype)", "Description=ApacheBench command line utility")
	if len(t4) != 0 {
		t.Fatalf("expected no false T1059 on benign word 'command' in detail, got %+v", t4)
	}
	t5 := MapFact("HAYABUSA-C2F690AC", "Log Cleared", "User=bob | attack:T1070.001 tactic:Stealth")
	if len(t5) != 1 || t5[0].ID != "T1070.001" {
		t.Fatalf("expected upstream tag T1070.001 preserved, got %+v", t5)
	}

	cases := []struct {
		rule, title, detail string
		wantID              string
	}{
		{"CORR-001", "", "", "T1552.001"},
		{"CORR-002", "", "", "T1070"},
		{"CORR-003", "", "", "T1195.002"},
		{"CORR-004", "", "", "T1574.006"},
		{"CORR-005", "", "", "T1071.001"},
		{"CORR-006", "", "", "T1195.002"},
		{"CORR-008", "", "", "T1071.001"},
		{"CORR-009", "", "", "T1190"},
		{"CORR-010", "", "", "T1071.004"},
		{"CORR-012", "", "", "T1070"},
		{"CORR-013", "", "", "T1190"},
		{"CORR-014", "", "", "T1195.002"},
		{"CORR-015", "", "", "T1574.006"},
		{"CORR-016", "", "", "T1195.002"},
		{"CORR-017", "", "", "T1552.001"},
		{"CORR-018", "", "", "T1609"},
		{"CORR-019", "", "", "T1195.002"},
		{"CORR-020", "", "", "T1027"},
		{"CORR-021", "", "", "T1552.005"},
		{"AGENTIR-RULES-BACKDOOR-001", "Hidden Unicode Tag Payload", "", "T1546"},
		{"AGENTIR-RULES-BACKDOOR-001", "Hidden Unicode Tag Payload", "", "T1027"},
		{"AGENTIR-UNICODE-001", "", "", "T1027"},
		{"RECON-WIRE-SSRF-001", "", "", "T1552.005"},
		{"RECON-WIRE-UNICODE-001", "", "", "T1027"},
		{"MCP-ARG-SSRF-001", "", "", "T1552.005"},
		{"MCP-RESP-UNI-001", "", "", "T1027"},
		{"MCP-AUDIT-009", "", "", "T1552.005"},
		{"MCP-DIFF-011", "", "", "T1552.005"},
		{"MCP-AUDIT-007", "Hidden Unicode smuggling", "", "T1027"},
		{"GRYPE-CVE-2026-5555", "", "", "T1195.002"},
		{"K8S-AUDIT-POD-EXEC", "", "", "T1609"},
		{"K8S-AUDIT-SECRET-ACCESS", "", "", "T1552.007"},
		{"K8S-AUDIT-RBAC-ESCALATION", "", "", "T1098"},
		{"K8S-AUDIT-TOKEN-REQUEST", "", "", "T1528"},
		{"K8S-AUDIT-PRIVILEGED-POD", "", "", "T1611"},
		{"K8S-AUDIT-IMPERSONATE", "", "", "T1078"},
		{"K8S-AUDIT-WEBHOOK-TAMPER", "", "", "T1070"},
		{"BT-FUSE-001", "", "", "T1574.006"},
		{"BT-FUSE-CVE-001", "", "", "T1190"},
		{"BT-SIGN-001", "", "", "T1553.002"},
		{"BT-SIGN-002", "", "", "T1574.006"},
		{"BT-2LAYER-001", "", "", "T1574.006"},
		{"BT-CVE-001", "", "", "T1195.002"},
		{"BT-IPC-003", "", "", "T1059"},
		{"CLOUDTRAIL-STOPLOGGING", "", "", "T1070"},
		{"CLOUDTRAIL-CREATEACCESSKEY", "", "", "T1098"},
		{"CLOUDTRAIL-GETSECRETVALUE", "", "", "T1552.001"},
		{"CLOUDTRAIL-CONSOLELOGIN", "", "", "T1078.004"},
		{"NUCLEI-CVE-2026-1", "", "", "T1190"},
		{"OSV-GHSA-1", "", "", "T1195.002"},
		{"VELO-HUNT", "LSASS", "sekurlsa::logonpasswords -enc wevtutil cl", "T1003.001"},
		{"TRIVY-SECRET-GH", "", "", "T1552.001"},
		{"TRIVY-CVE-1", "", "", "T1195.002"},
		{"SURICATA-ALERT-1", "", "", "T1071.001"},
		{"ZEEK-NOTICE", "", "", "T1071.001"},
		{"ZIZMOR-ARTIPACKED", "", "", "T1552.001"},
		{"FUSE-CVE-2026-70597", "", "", "T1190"},
		{"FUSE-001", "", "", "T1574.006"},
		{"SIGN-MAC-001", "", "", "T1553.002"},
		{"SIGN-WIN-001", "", "", "T1553.002"},
		{"SIGN-MAC-003", "", "", "T1574.006"},
		{"MCP-DIFF-006", "shell exec", "", "T1059"},
		{"NET-TLS_SNI", "", "", "T1071.001"},
		{"YARA-MATCH", "token beacon electron_run_as_node", "", "T1552.001"},
		{"SIGMA-PS", "PowerShell suspicious", "", "T1059"},
		{"CUSTOM", "", "attack:T1041", "T1041"},
	}
	for _, tc := range cases {
		got := MapFact(tc.rule, tc.title, tc.detail)
		found := false
		for _, tech := range got {
			if tech.ID == tc.wantID {
				found = true
			}
			if tech.ID == "" || tech.Tactic == "" {
				t.Fatalf("%s returned incomplete technique: %+v", tc.rule, tech)
			}
		}
		if !found {
			t.Errorf("MapFact(%q) missing %s, got %+v", tc.rule, tc.wantID, got)
		}
	}
}
