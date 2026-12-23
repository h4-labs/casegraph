package export

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestExports(t *testing.T) {
	snap := store.Snapshot{
		Summary: store.Summary{
			Case:          store.Case{Name: "demo", TargetPath: "/target"},
			NodeCount:     1,
			EdgeCount:     0,
			FactCount:     1,
			RunCount:      1,
			EvidenceCount: 1,
		},
		SkillRuns: []store.SkillRun{{ID: 1, SkillID: "zizmor", Status: "FINDINGS", ExitCode: 1, StdoutSHA256: strings.Repeat("a", 64)}},
		Nodes:     []store.Node{{ID: 1, Kind: "workflow", Key: "ci.yml", Label: "ci.yml"}},
		Facts: []store.Fact{{
			ID: 1, SkillRunID: 1, RuleID: "ZIZMOR-ARTIPACKED", Severity: "MEDIUM",
			Title: "cred | persistence", SourcePath: "ci.yml",
			EvidenceSHA256: strings.Repeat("b", 64), AnchorRef: "line:7-9:audit:artipacked",
			LinkedNodeIDs: []int64{1},
		}},
	}

	sarif, err := ToSARIF(snap, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarif, &parsed); err != nil || parsed["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF: %v", err)
	}
	dot := ToDOT(snap)
	if !strings.Contains(dot, "f1 -> n1") {
		t.Fatalf("missing link in DOT: %s", dot)
	}
	md := ToMarkdown(snap)
	if !strings.Contains(md, `cred \| persistence`) || !strings.Contains(md, "T1195.002") {
		t.Fatalf("expected escaped pipe and ATT&CK ID in Markdown: %s", md)
	}
	ocsf, err := ToOCSFJSONL(snap, "0.3.0")
	if err != nil || !strings.Contains(string(ocsf), `"class_uid":2004`) || !strings.Contains(string(ocsf), `"T1195.002"`) {
		t.Fatalf("invalid OCSF JSONL: %s err=%v", string(ocsf), err)
	}
	snap.Facts[0].Title = `<script>alert(1)</script>`
	htmlOut, err := ToHTML(snap, "0.3.0")
	if err != nil || strings.Contains(string(htmlOut), "<script>") || !strings.Contains(string(htmlOut), "&lt;script&gt;") {
		t.Fatalf("HTML report missing XSS escaping: err=%v", err)
	}
}
