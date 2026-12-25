package fleet

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestFleetAggregateSharedObservables(t *testing.T) {
	ctx := context.Background()
	td := t.TempDir()
	sha := strings.Repeat("a", 64)

	makeCase := func(file, name, fp string) string {
		p := filepath.Join(td, file)
		st, err := store.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		c, err := st.CreateOrGetCase(ctx, name, name, "test")
		if err != nil {
			t.Fatal(err)
		}
		rid, err := st.RecordSkillRun(ctx, store.SkillRun{CaseID: c.ID, SkillID: "secretscan", TargetPath: name, Status: "FINDINGS", StdoutSHA256: sha})
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, err = st.ApplyDelta(ctx, c.ID, rid, store.GraphDelta{
			Nodes: []store.Node{{Kind: "secret_fp", Key: fp, Label: fp}},
			Facts: []store.FactInput{{
				RuleID: "SECRET-TEST", Severity: "HIGH", Title: "leaked", SourcePath: "a.go",
				EvidenceSHA256: sha, AnchorRef: "line:1",
				Links: []store.NodeRef{{Kind: "secret_fp", Key: fp, Role: "secret_fp"}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
		return p
	}
	db1 := makeCase("repo1.db", "repo-a", "deadbeef0102")
	db2 := makeCase("repo2.db", "repo-b", "deadbeef0102")

	rep, err := Aggregate(ctx, []string{db1, db2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Cases) != 2 || len(rep.SharedObservable) != 1 || rep.SharedObservable[0].CaseCount != 2 {
		t.Fatalf("unexpected fleet report: %+v", rep)
	}
	txt := FormatText(rep)
	if !strings.Contains(txt, "deadbeef0102") || !strings.Contains(txt, "repo-a, repo-b") {
		t.Fatalf("fleet text missing shared observable:\n%s", txt)
	}

	// DiscoverDBs finds both DBs plus gracefully skips a corrupt/non-SQLite .db file.
	badDB := filepath.Join(td, "corrupt.db")
	if err := os.WriteFile(badDB, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := DiscoverDBs(td)
	if err != nil || len(found) != 3 {
		t.Fatalf("expected 3 discovered .db files, got %v err=%v", found, err)
	}
	rep2, err := Aggregate(ctx, found)
	if err != nil || len(rep2.Cases) != 2 || len(rep2.SkippedDBs) != 1 {
		t.Fatalf("expected 2 cases and 1 skipped DB, got %+v err=%v", rep2, err)
	}
	md := FormatMarkdown(rep2)
	if !strings.Contains(md, "# Fleet Security Summary") || !strings.Contains(md, "deadbeef0102") || !strings.Contains(md, "corrupt.db") {
		t.Fatalf("fleet markdown missing expected sections:\n%s", md)
	}
}
