package export

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestToSTIXBundle_PackageHasRelationAndSafeFallbackPattern(t *testing.T) {
	snap := store.Snapshot{
		Summary: store.Summary{
			Case: store.Case{ID: 1, Name: "stix-test", TargetPath: "demo"},
		},
		Nodes: []store.Node{
			{ID: 1, Kind: "package", Key: "pkg:npm/left-pad@1.0.0", Label: "left-pad@1.0.0"},
			{ID: 2, Kind: "cve", Key: "CVE-2026-0001", Label: "CVE-2026-0001"},
		},
		Edges: []store.Edge{
			{ID: 1, SrcNodeID: 1, SrcKind: "package", DstNodeID: 2, DstKind: "cve", Rel: "affected_by"},
		},
		Facts: []store.Fact{
			{
				ID:             1,
				RuleID:         "TEST-1",
				Severity:       "HIGH",
				Title:          "Test finding with non-hex evidence",
				SourcePath:     "o'connor/report.json",
				EvidenceSHA256: "not-a-sha256",
				AnchorRef:      "a1",
			},
		},
	}
	raw, err := ToSTIXBundle(snap, "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	var sawRelated, sawSafePattern bool
	for _, o := range bundle.Objects {
		if o["type"] == "relationship" && o["relationship_type"] == "related-to" && o["description"] == "affected_by" {
			sawRelated = true
		}
		if o["type"] == "indicator" {
			pat, _ := o["pattern"].(string)
			if strings.Contains(pat, `file:name = 'o\'connor/report.json'`) {
				sawSafePattern = true
			}
			if strings.Contains(pat, "not-a-sha256") {
				t.Fatalf("unexpected invalid SHA-256 fallback pattern: %s", pat)
			}
		}
	}
	if !sawRelated {
		t.Fatal("expected package -> cve affected_by edge to emit STIX 2.1 'related-to' relationship")
	}
	if !sawSafePattern {
		t.Fatal("expected escaped file:name fallback pattern for non-hex evidence hash")
	}
}
