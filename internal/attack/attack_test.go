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
}
