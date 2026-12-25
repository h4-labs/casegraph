package trace

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestBuildTraceAndHuntQueries(t *testing.T) {
	h := strings.Repeat("d", 64)
	snap := store.Snapshot{
		Nodes: []store.Node{
			{ID: 1, Kind: "ip", Key: "10.0.0.5", Label: "10.0.0.5"},
			{ID: 2, Kind: "domain", Key: `bad"c2.example`, Label: `bad"c2.example`},
			{ID: 3, Kind: "hash", Key: h, Label: h[:12]},
			{ID: 4, Kind: "ip", Key: "198.51.100.99", Label: "198.51.100.99"},
		},
		Edges: []store.Edge{
			{ID: 1, SrcNodeID: 1, Rel: "queried_domain", DstNodeID: 2},
			{ID: 2, SrcNodeID: 2, Rel: "served_hash", DstNodeID: 3},
			{ID: 3, SrcNodeID: 3, Rel: "from_ip", DstNodeID: 4},
		},
		Facts: []store.Fact{
			{ID: 1, RuleID: "SURICATA-ALERT-100", Severity: "HIGH", Title: "Beacon", AnchorRef: "eve:1", LinkedNodeIDs: []int64{1, 2}},
			{ID: 2, RuleID: "HAYABUSA-1", Severity: "HIGH", Title: "Exec", AnchorRef: "eid:1", LinkedNodeIDs: []int64{3}},
		},
	}

	r1 := Build(snap, "ip:10.0.0.5", 1)
	if len(r1.Nodes) != 2 {
		t.Fatalf("expected 2 nodes at depth=1, got %d", len(r1.Nodes))
	}
	r2 := Build(snap, "ip:10.0.0.5", 2)
	if len(r2.Nodes) != 3 || len(r2.Facts) != 2 {
		t.Fatalf("expected 3 nodes & 2 facts at depth=2, got nodes=%d facts=%d", len(r2.Nodes), len(r2.Facts))
	}
	if len(r2.HuntQueries.SPL) == 0 || len(r2.HuntQueries.KQL) == 0 || len(r2.HuntQueries.Zeek) == 0 {
		t.Fatalf("expected SPL/KQL/Zeek hunt queries, got %+v", r2.HuntQueries)
	}
	// Verify double-quote escaping in generated queries.
	if !strings.Contains(strings.Join(r2.HuntQueries.KQL, "\n"), `bad\"c2.example`) {
		t.Fatalf("expected escaped quote in KQL query: %+v", r2.HuntQueries.KQL)
	}
	// Verify CR/LF/NUL control characters cannot inject newlines into generated queries.
	snap.Nodes[1].Key = "evil\r\n| extend pwn=1\x00.example"
	rCtrl := Build(snap, "ip:10.0.0.5", 2)
	allQ := append(append([]string{}, rCtrl.HuntQueries.SPL...), rCtrl.HuntQueries.KQL...)
	for _, q := range allQ {
		if strings.ContainsAny(q, "\r\n\x00") {
			t.Fatalf("control chars leaked into hunt query: %q", q)
		}
	}
	if !strings.Contains(strings.Join(allQ, "\n"), `"evil| extend pwn=1.example"`) {
		t.Fatalf("expected sanitized domain literal in hunt queries: %+v", allQ)
	}
	txt := FormatText(r2)
	if !strings.Contains(txt, "[hop 2] hash:"+h) || !strings.Contains(txt, "SPL :") {
		t.Fatalf("unexpected trace text: %s", txt)
	}
}
