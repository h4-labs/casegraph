package planner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
)

func TestRecommendDeterministic(t *testing.T) {
	specs := []skill.Spec{
		{ID: "builtin-inventory", Builtin: true, Parser: "builtin-inventory"},
		{ID: "zizmor", Binaries: []string{"zizmor"}, Parser: "zizmor"},
		{ID: "tshark", Binaries: []string{"tshark"}, Parser: "tshark-tsv"},
	}
	snap := store.Snapshot{
		Summary:   store.Summary{EvidenceCount: 2, NodesByKind: map[string]int{"workflow": 1}},
		SkillRuns: []store.SkillRun{{SkillID: "builtin-inventory", Status: "OK"}},
		Evidence:  []store.EvidenceFile{{Path: "ci.yml", FileKind: "github_workflow"}},
	}
	recs := RecommendDeterministic(snap, specs)
	if len(recs) != 1 || recs[0].SkillID != "zizmor" {
		t.Fatalf("expected only zizmor recommendation, got %+v", recs)
	}
}

func TestSuggestWithLocalLLMRejectsUnknownSkills(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": `[{"skill_id":"hallucinated-exploit","reason":"fake"},{"skill_id":"zizmor","reason":"workflows present"}]`}},
			},
		})
	}))
	defer srv.Close()

	specs := []skill.Spec{{ID: "zizmor", Binaries: []string{"zizmor"}, Parser: "zizmor"}}
	recs, err := SuggestWithLocalLLM(context.Background(), srv.URL, "fast-9b", store.Snapshot{}, specs)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].SkillID != "zizmor" || recs[0].Source != "llm_proposal" {
		t.Fatalf("unexpected filtered recommendations: %+v", recs)
	}
}
