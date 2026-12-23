package export

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestToSTIXBundleValidAndDeterministic(t *testing.T) {
	sha := strings.Repeat("c", 64)
	snap := store.Snapshot{
		Summary: store.Summary{
			Case: store.Case{Name: "stix-demo", TargetPath: "/ev", UpdatedAt: "2026-12-23T12:00:00Z"},
		},
		Nodes: []store.Node{
			{ID: 1, Kind: "ip", Key: "203.0.113.42", Label: "203.0.113.42"},
			{ID: 2, Kind: "ip", Key: "2001:db8::1", Label: "2001:db8::1"},
			{ID: 3, Kind: "domain", Key: "bad.example", Label: "bad.example"},
			{ID: 4, Kind: "hash", Key: sha, Label: sha[:12]},
			{ID: 5, Kind: "package", Key: "pkg:npm/hono@4.0.0", Label: "hono@4.0.0"},
			{ID: 6, Kind: "cve", Key: "CVE-2026-4242", Label: "CVE-2026-4242"},
		},
		Edges: []store.Edge{
			{ID: 1, SrcNodeID: 5, Rel: "affected_by", DstNodeID: 6},
			{ID: 2, SrcNodeID: 1, Rel: "queried_domain", DstNodeID: 3},
		},
		Facts: []store.Fact{
			{
				ID: 1, SkillID: "suricata-eve", RuleID: "SURICATA-ALERT-2049999", Severity: "HIGH",
				Title: "ET MALWARE Beacon", Detail: "c2 beacon", SourcePath: "eve.json",
				EvidenceSHA256: sha, AnchorRef: "eve:alert:line:1", ObservedAt: "2026-12-23T12:00:00Z",
				LinkedNodeIDs: []int64{1, 3, 4},
			},
			{
				ID: 2, SkillID: "trivy-json", RuleID: "TRIVY-CVE-2026-4242", Severity: "CRITICAL",
				Title: "Route bypass", Detail: "pkg=hono", SourcePath: "package-lock.json",
				EvidenceSHA256: sha, AnchorRef: "trivy:vuln:CVE-2026-4242",
				LinkedNodeIDs: []int64{5, 6},
			},
		},
	}

	b1, err := ToSTIXBundle(snap, "0.4.0")
	if err != nil {
		t.Fatal(err)
	}
	b2, err := ToSTIXBundle(snap, "0.4.0")
	if err != nil {
		t.Fatal(err)
	}
	if string(b1) != string(b2) {
		t.Fatal("STIX bundle export is not deterministic")
	}

	var bundle struct {
		Type    string           `json:"type"`
		ID      string           `json:"id"`
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(b1, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Type != "bundle" {
		t.Fatalf("unexpected bundle type: %s", bundle.Type)
	}

	idRe := regexp.MustCompile(`^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	ids := map[string]bool{}
	for _, obj := range bundle.Objects {
		id, _ := obj["id"].(string)
		if !idRe.MatchString(id) {
			t.Fatalf("invalid deterministic UUIDv5 STIX ID: %s", id)
		}
		if obj["spec_version"] != "2.1" {
			t.Fatalf("missing spec_version 2.1 on %s", id)
		}
		ids[id] = true
	}

	// Verify zero dangling references across relationships and report.
	hasReport := false
	for _, obj := range bundle.Objects {
		switch obj["type"] {
		case "relationship":
			sr, _ := obj["source_ref"].(string)
			tr, _ := obj["target_ref"].(string)
			if !ids[sr] || !ids[tr] {
				t.Fatalf("dangling relationship ref: %s -> %s", sr, tr)
			}
		case "report":
			hasReport = true
			refs, _ := obj["object_refs"].([]any)
			for _, r := range refs {
				rs, _ := r.(string)
				if !ids[rs] {
					t.Fatalf("dangling report object_ref: %s", rs)
				}
			}
		}
	}
	if !hasReport {
		t.Fatal("STIX bundle missing report object")
	}
}
