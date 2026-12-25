package correlate

import (
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestWave46_ParseRuleValidationAndNoSelfCorrelation(t *testing.T) {
	badRules := []string{
		"id: X1\ntitle: Bad sev\nseverity: URGENT\nkind: fact_match\n",
		"id: X2\ntitle: Empty matcher\nseverity: HIGH\nkind: fact_match\ndetail_contains_any:\n  - \"\"\n",
		"id: X3\ntitle: Missing entity\nseverity: HIGH\nkind: shared_entity_rule_pair\nprimary_rule_prefixes:\n  - A-\nsecondary_rule_prefixes:\n  - B-\n",
	}
	for _, y := range badRules {
		if _, err := ParseRule([]byte(y), "test.yaml"); err == nil {
			t.Fatalf("expected ParseRule error for %q", y)
		}
	}

	// Single fact matching both primary and secondary prefixes must not self-correlate.
	snap := store.Snapshot{
		Nodes: []store.Node{{ID: 1, Kind: "file", Key: "a.js", Label: "a.js"}},
		Facts: []store.Fact{{ID: 10, SkillID: "s1", RuleID: "SAME-1", Severity: "HIGH", Title: "one", SourcePath: "a.js", EvidenceSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", AnchorRef: "a1", LinkedNodeIDs: []int64{1}}},
	}
	rule := Rule{
		ID:                    "CORR-SELF",
		Title:                 "No self",
		Severity:              "HIGH",
		Kind:                  "shared_entity_rule_pair",
		EntityKind:            "file",
		PrimaryRulePrefixes:   []string{"SAME-"},
		SecondaryRulePrefixes: []string{"SAME-"},
	}
	delta := Evaluate(snap, []Rule{rule}, nil)
	if len(delta.Facts) != 0 {
		t.Fatalf("expected 0 self-correlated facts, got %+v", delta.Facts)
	}
}
