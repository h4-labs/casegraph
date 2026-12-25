package export

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func FuzzAllExports(f *testing.F) {
	f.Add("demo", "HIGH", "RULE-1", "title", "detail", "process", `"C:\Temp\a.exe" https://x.test/b`, "c2.example", "93.184.216.34", strings.Repeat("a", 64))
	f.Add("x|y", "CRITICAL", "CORR-001", "<script>", "line\n2", "domain", "evil.test", "sub.evil.test", "10.0.0.1", "not-a-hash")

	f.Fuzz(func(t *testing.T, caseName, sev, ruleID, title, detail, nodeKind, nodeKey, dom, ip, hash string) {
		snap := store.Snapshot{
			Summary: store.Summary{Case: store.Case{Name: caseName, TargetPath: "/t", UpdatedAt: "2026-12-25T00:00:00Z"}},
			Nodes: []store.Node{
				{ID: 1, Kind: nodeKind, Key: nodeKey, Label: nodeKey},
				{ID: 2, Kind: "domain", Key: dom, Label: dom},
				{ID: 3, Kind: "ip", Key: ip, Label: ip},
				{ID: 4, Kind: "hash", Key: hash, Label: hash},
			},
			Edges: []store.Edge{
				{SrcNodeID: 1, DstNodeID: 2, Rel: "queried_domain", SrcKind: nodeKind, DstKind: "domain"},
			},
			Facts: []store.Fact{
				{ID: 1, SkillID: "fuzz", RuleID: ruleID, Severity: sev, Title: title, Detail: detail, SourcePath: nodeKey, EvidenceSHA256: hash, AnchorRef: "row:1", LinkedNodeIDs: []int64{1, 2, 3, 4}},
			},
		}
		_, _ = ToSigmaYAML(snap)
		_, _ = ToSTIXBundle(snap, "0.9.0")
		_, _ = ToOCSFJSONL(snap, "0.9.0")
		_, _ = ToBloodHoundOpenGraph(snap)
		_, _ = ToATTACKNavigatorLayer(snap)
		_, _ = ToSARIF(snap, "0.9.0")
		_, _ = ToHTML(snap, "0.9.0")
		_ = ToMarkdown(snap)
		_ = ToDOT(snap)
	})
}
