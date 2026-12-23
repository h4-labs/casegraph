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
}
