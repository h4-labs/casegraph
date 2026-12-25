package correlate

import (
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestRecomputeSnapshotFacts_DropsOrphanedCorrAfterWaiver(t *testing.T) {
	rules := []Rule{{
		ID:                    "CORR-TEST-1",
		Title:                 "Matched pair",
		Severity:              "CRITICAL",
		Kind:                  "co_occurrence",
		Description:           "synthetic co-occurrence",
		PrimaryRulePrefixes:   []string{"ALPHA-"},
		SecondaryRulePrefixes: []string{"BETA-"},
	}}
	snap := store.Snapshot{
		Nodes: []store.Node{{ID: 1, Kind: "host", Key: "srv1", Label: "srv1"}},
		Facts: []store.Fact{
			{ID: 1, SkillID: "alpha", RuleID: "ALPHA-1", Severity: "HIGH", SourcePath: "a.json", EvidenceSHA256: "aaaa", AnchorRef: "1", LinkedNodeIDs: []int64{1}},
			// BETA-1 was waived by policy so only ALPHA-1 survives, plus stale pre-policy CORR-TEST-1.
			{ID: 2, SkillID: "correlate", RuleID: "CORR-TEST-1", Severity: "CRITICAL", SourcePath: "a.json", EvidenceSHA256: "aaaa", AnchorRef: "corr:stale", LinkedNodeIDs: []int64{1}},
		},
	}
	out := RecomputeSnapshotFacts(snap, rules, nil)
	if len(out.Facts) != 1 || out.Facts[0].RuleID != "ALPHA-1" {
		t.Fatalf("expected orphaned CORR-TEST-1 to be dropped, got %+v", out.Facts)
	}

	// When both base facts survive, CORR-TEST-1 is recomputed unless explicitly skipped.
	snap.Facts = append(snap.Facts[:1], store.Fact{
		ID: 3, SkillID: "beta", RuleID: "BETA-1", Severity: "HIGH", SourcePath: "b.json", EvidenceSHA256: "bbbb", AnchorRef: "2", LinkedNodeIDs: []int64{1},
	})
	both := RecomputeSnapshotFacts(snap, rules, nil)
	if len(both.Facts) != 3 || both.Summary.FactsBySev["CRITICAL"] != 1 {
		t.Fatalf("expected CORR-TEST-1 recomputed, got %+v", both.Facts)
	}
	skipped := RecomputeSnapshotFacts(snap, rules, map[string]bool{"CORR-TEST-1": true})
	if len(skipped.Facts) != 2 {
		t.Fatalf("expected explicit skipRule to suppress CORR-TEST-1, got %+v", skipped.Facts)
	}
}
