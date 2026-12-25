package export

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestWave46_STIXIPv4MappedAndDistinctEmptyAnchors(t *testing.T) {
	snap := store.Snapshot{
		Summary: store.Summary{Case: store.Case{ID: 1, Name: "w46", TargetPath: "demo"}},
		Nodes: []store.Node{
			{ID: 1, Kind: "ip", Key: "::ffff:1.2.3.4", Label: "::ffff:1.2.3.4"},
		},
		Facts: []store.Fact{
			{ID: 1, SkillID: "skill-a", RuleID: "R1", Severity: "HIGH", Title: "Fact A", SourcePath: "a.json", LinkedNodeIDs: []int64{1}},
			{ID: 2, SkillID: "skill-b", RuleID: "R1", Severity: "HIGH", Title: "Fact B", SourcePath: "b.json", LinkedNodeIDs: []int64{1}},
			{ID: 3, SkillID: "skill-c", RuleID: "R2", Severity: "INFO", Title: "Info noise", SourcePath: "c.json"},
		},
	}

	rawSTIX, err := ToSTIXBundle(snap, "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(rawSTIX, &bundle); err != nil {
		t.Fatal(err)
	}
	indCount := 0
	for _, o := range bundle.Objects {
		if o["type"] == "indicator" {
			indCount++
			pat, _ := o["pattern"].(string)
			if strings.Contains(pat, "::ffff:") || !strings.Contains(pat, "[ipv4-addr:value = '1.2.3.4']") {
				t.Fatalf("expected canonical IPv4 STIX pattern, got %q", pat)
			}
		}
	}
	if indCount != 2 {
		t.Fatalf("expected 2 distinct STIX indicators for empty-anchor facts, got %d", indCount)
	}

	rawOG, err := ToBloodHoundOpenGraph(snap)
	if err != nil {
		t.Fatal(err)
	}
	var og struct {
		Graph struct {
			Nodes []map[string]any `json:"nodes"`
		} `json:"graph"`
	}
	if err := json.Unmarshal(rawOG, &og); err != nil {
		t.Fatal(err)
	}
	ogFindings := 0
	for _, n := range og.Graph.Nodes {
		for _, k := range n["kinds"].([]any) {
			if k == "CGFinding" {
				ogFindings++
			}
		}
	}
	if ogFindings != 2 {
		t.Fatalf("expected 2 distinct CGFinding OpenGraph nodes, got %d", ogFindings)
	}

	rawNav, err := ToATTACKNavigatorLayer(snap)
	if err != nil {
		t.Fatal(err)
	}
	var nav struct {
		Techniques []map[string]any `json:"techniques"`
	}
	if err := json.Unmarshal(rawNav, &nav); err != nil {
		t.Fatal(err)
	}
	for _, tech := range nav.Techniques {
		if _, hasColor := tech["color"]; hasColor {
			t.Fatalf("expected Navigator technique %v to omit hardcoded color so gradient applies", tech["techniqueID"])
		}
	}
}
