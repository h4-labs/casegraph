package export

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestOpenGraphAndNavigatorSchemas(t *testing.T) {
	sha := strings.Repeat("f", 64)
	snap := store.Snapshot{
		Summary: store.Summary{
			Case:          store.Case{Name: "interop", TargetPath: "/ev"},
			NodeCount:     2,
			EdgeCount:     1,
			FactCount:     2,
			EvidenceCount: 1,
		},
		Nodes: []store.Node{
			{ID: 1, Kind: "package", Key: "pkg:npm/hono@4.0.0", Label: "hono@4.0.0"},
			{ID: 2, Kind: "cve", Key: "CVE-2026-4242", Label: "CVE-2026-4242"},
		},
		Edges: []store.Edge{
			{ID: 1, SrcNodeID: 1, Rel: "affected_by", DstNodeID: 2},
		},
		Facts: []store.Fact{
			{ID: 1, SkillID: "trivy-json", RuleID: "TRIVY-CVE-2026-4242", Severity: "CRITICAL", Title: "Bypass", SourcePath: "lock", EvidenceSHA256: sha, AnchorRef: "v1", LinkedNodeIDs: []int64{1, 2}},
			{ID: 2, SkillID: "correlate", RuleID: "CORR-009", Severity: "HIGH", Title: "Confirmed in SBOM", SourcePath: "lock", EvidenceSHA256: sha, AnchorRef: "corr:9", LinkedNodeIDs: []int64{1}},
		},
	}

	ogRaw, err := ToBloodHoundOpenGraph(snap)
	if err != nil {
		t.Fatal(err)
	}
	var og struct {
		Metadata map[string]any `json:"metadata"`
		Graph    struct {
			Nodes []struct {
				ID         string         `json:"id"`
				Kinds      []string       `json:"kinds"`
				Properties map[string]any `json:"properties"`
			} `json:"nodes"`
			Edges []struct {
				Kind  string            `json:"kind"`
				Start map[string]string `json:"start"`
				End   map[string]string `json:"end"`
			} `json:"edges"`
		} `json:"graph"`
	}
	if err := json.Unmarshal(ogRaw, &og); err != nil {
		t.Fatal(err)
	}
	// BloodHound OpenGraph metadata constraint: ONLY source_kind allowed.
	if len(og.Metadata) != 1 || og.Metadata["source_kind"] != "Casegraph" {
		t.Fatalf("invalid OpenGraph metadata: %+v", og.Metadata)
	}
	ids := map[string]bool{}
	for _, n := range og.Graph.Nodes {
		if strings.Contains(n.ID, ":") {
			t.Fatalf("OpenGraph node ID must not contain colons: %s", n.ID)
		}
		if len(n.Kinds) == 0 || len(n.Kinds) > 3 {
			t.Fatalf("OpenGraph node kinds must be 1..3: %+v", n)
		}
		ids[n.ID] = true
	}
	for _, e := range og.Graph.Edges {
		if !ids[e.Start["value"]] || !ids[e.End["value"]] {
			t.Fatalf("OpenGraph edge has dangling endpoint: %+v", e)
		}
	}

	navRaw, err := ToATTACKNavigatorLayer(snap)
	if err != nil {
		t.Fatal(err)
	}
	var nav struct {
		Versions   map[string]string `json:"versions"`
		Domain     string            `json:"domain"`
		Techniques []map[string]any  `json:"techniques"`
	}
	if err := json.Unmarshal(navRaw, &nav); err != nil {
		t.Fatal(err)
	}
	if nav.Versions["layer"] != "4.5" || nav.Domain != "enterprise-attack" || len(nav.Techniques) == 0 {
		t.Fatalf("unexpected Navigator v4.5 layer: %+v", nav)
	}

	// Verify upgraded HTML contains SVG chain diagram and zero script tags.
	htmlOut, err := ToHTML(snap, "0.5.0")
	if err != nil {
		t.Fatal(err)
	}
	hs := string(htmlOut)
	if !strings.Contains(hs, "<svg") || !strings.Contains(hs, "Choke-Point Remediation Priority") || strings.Contains(hs, "<script") {
		t.Fatalf("upgraded HTML missing SVG/choke-points or contains script tag")
	}
}
