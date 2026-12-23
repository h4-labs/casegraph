package correlate

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/correlations"
	"github.com/h4-labs/casegraph/internal/store"
)

func TestEmbeddedRulesAndEvaluators(t *testing.T) {
	rules, err := LoadWithOverlay(correlations.FS, ".", "")
	if err != nil {
		t.Fatalf("LoadWithOverlay: %v", err)
	}
	if len(rules) < 6 {
		t.Fatalf("expected >= 6 embedded correlation rules, got %d", len(rules))
	}

	sha := strings.Repeat("a", 64)
	snap := store.Snapshot{
		Nodes: []store.Node{
			{ID: 1, Kind: "secret_fp", Key: "deadbeef01020304", Label: "fp"},
			{ID: 2, Kind: "domain", Key: "beacon.example", Label: "beacon.example"},
			{ID: 3, Kind: "electron_app", Key: "/apps/demo", Label: "demo"},
			{ID: 4, Kind: "file", Key: "app.js", Label: "app.js"},
		},
		Facts: []store.Fact{
			{ID: 1, SkillID: "agentir-leakcheck", RuleID: "AGENTIR-GITHUB_PAT", Severity: "CRITICAL", Title: "key", Detail: "deleted_or_sidecar=true", SourcePath: "store.db", EvidenceSHA256: sha, AnchorRef: "layer:DELETED_WAL_HISTORY", LinkedNodeIDs: []int64{1}},
			{ID: 2, SkillID: "betterleaks", RuleID: "SECRET-GITHUB-PAT", Severity: "HIGH", Title: "key", Detail: "line 1", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "line:1", LinkedNodeIDs: []int64{1, 4}},
			{ID: 3, SkillID: "zizmor", RuleID: "ZIZMOR-TEMPLATE-INJECTION", Severity: "HIGH", Title: "inj", Detail: "expr", SourcePath: "ci.yml", EvidenceSHA256: sha, AnchorRef: "line:5-5"},
			{ID: 4, SkillID: "asar-census", RuleID: "FUSE-001", Severity: "HIGH", Title: "RunAsNode", Detail: "enabled", SourcePath: "demo.bin", EvidenceSHA256: sha, AnchorRef: "offset:0x4", LinkedNodeIDs: []int64{3}},
			{ID: 5, SkillID: "hayabusa", RuleID: "HAYABUSA-1", Severity: "HIGH", Title: "ELECTRON_RUN_AS_NODE dns", Detail: "queried beacon.example", SourcePath: "sec.evtx", EvidenceSHA256: sha, AnchorRef: "record:42"},
			{ID: 6, SkillID: "mcp-diff", RuleID: "MCP-DIFF-001", Severity: "HIGH", Title: "drift", Detail: "endpoint changed", SourcePath: "diff.json", EvidenceSHA256: sha, AnchorRef: "diff:1"},
			{ID: 7, SkillID: "sarif", RuleID: "SARIF-OPENGREP-SQLI", Severity: "HIGH", Title: "sqli", Detail: "query", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "line:12", LinkedNodeIDs: []int64{4}},
		},
	}

	delta := Evaluate(snap, rules, nil)
	got := map[string]bool{}
	for _, f := range delta.Facts {
		got[f.RuleID] = true
		if len(f.EvidenceSHA256) != 64 || f.SourcePath == "" || f.AnchorRef == "" {
			t.Fatalf("correlation fact missing anchor invariant: %+v", f)
		}
	}
	for _, id := range []string{"CORR-001", "CORR-002", "CORR-003", "CORR-004", "CORR-005", "CORR-006", "CORR-007"} {
		if !got[id] {
			t.Fatalf("expected %s to fire, got %v", id, got)
		}
	}

	// Regression: LIVE_TEXT agentir fact with deleted_or_sidecar=false must NOT trigger CORR-002.
	liveSnap := store.Snapshot{
		Facts: []store.Fact{{
			ID: 10, SkillID: "agentir-leakcheck", RuleID: "AGENTIR-GITHUB_PAT", Severity: "CRITICAL",
			Title: "Exposed github_pat in LIVE_TEXT", Detail: "agent=claude_code deleted_or_sidecar=false",
			SourcePath: "history.jsonl", EvidenceSHA256: sha, AnchorRef: "layer:LIVE_TEXT:fp:123456789abc",
		}},
	}
	liveDelta := Evaluate(liveSnap, rules, nil)
	for _, f := range liveDelta.Facts {
		if f.RuleID == "CORR-002" {
			t.Fatalf("CORR-002 must not fire on LIVE_TEXT with deleted_or_sidecar=false: %+v", f)
		}
	}
}
