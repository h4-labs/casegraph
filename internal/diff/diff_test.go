package diff

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestCompare(t *testing.T) {
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	before := store.Snapshot{
		Summary:  store.Summary{Case: store.Case{Name: "mon"}},
		Evidence: []store.EvidenceFile{{Path: "a.yml", SHA256: shaA}, {Path: "old.log", SHA256: shaA}},
		Nodes:    []store.Node{{Kind: "file", Key: "a.yml"}},
		Facts:    []store.Fact{{RuleID: "OLD-1", Severity: "MEDIUM", SourcePath: "old.log", AnchorRef: "line:1"}},
	}
	after := store.Snapshot{
		Summary:  store.Summary{Case: store.Case{Name: "fri"}},
		Evidence: []store.EvidenceFile{{Path: "a.yml", SHA256: shaB}, {Path: "new.env", SHA256: shaB}},
		Nodes:    []store.Node{{Kind: "file", Key: "a.yml"}, {Kind: "secret_fp", Key: "fp1"}},
		Facts:    []store.Fact{{RuleID: "CORR-001", Severity: "CRITICAL", SourcePath: "new.env", AnchorRef: "line:1"}},
	}
	rep := Compare(before, after)
	if len(rep.EvidenceDiff) != 3 || len(rep.AddedNodes) != 1 || rep.NewCriticalCnt != 1 || len(rep.ResolvedFacts) != 1 {
		t.Fatalf("unexpected diff report: %+v", rep)
	}
	md := FormatMarkdown(rep)
	if !strings.Contains(md, "CORR-001") || !strings.Contains(md, "MODIFIED") {
		t.Fatalf("markdown missing expected diff items:\n%s", md)
	}
}
