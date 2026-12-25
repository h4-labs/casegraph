package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreEnforcesAnchoredFactsAndNoRawSecrets(t *testing.T) {
	ctx := context.Background()
	td := t.TempDir()
	dbPath := filepath.Join(td, "case.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	c, err := st.CreateOrGetCase(ctx, "demo", td, "synthetic test case")
	if err != nil {
		t.Fatalf("CreateOrGetCase: %v", err)
	}
	if err := st.SeedDefaultHypotheses(ctx, c.ID); err != nil {
		t.Fatalf("SeedDefaultHypotheses: %v", err)
	}

	runID, err := st.RecordSkillRun(ctx, SkillRun{
		CaseID:     c.ID,
		SkillID:    "builtin-inventory",
		TargetPath: td,
		Status:     "FINDINGS",
		ExitCode:   0,
	})
	if err != nil {
		t.Fatalf("RecordSkillRun: %v", err)
	}

	// SQLite CHECK constraint must reject unanchored facts even via raw SQL.
	if err := st.DBExecRaw(ctx,
		`INSERT INTO facts(case_id,skill_run_id,rule_id,severity,title,source_path,evidence_sha256,anchor_ref,dedup_hash,created_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?)`,
		c.ID, runID, "BAD-RULE", "HIGH", "unanchored", "a.txt", "not-a-hash", "line:1", "d1", "2026-12-23T00:00:00Z",
	); err == nil {
		t.Fatal("expected CHECK constraint error for invalid evidence_sha256")
	}
	if err := st.DBExecRaw(ctx,
		`INSERT INTO facts(case_id,skill_run_id,rule_id,severity,title,source_path,evidence_sha256,anchor_ref,dedup_hash,created_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?)`,
		c.ID, runID, "BAD-ANCHOR", "HIGH", "no anchor", "a.txt", strings.Repeat("a", 64), "   ", "d2", "2026-12-23T00:00:00Z",
	); err == nil {
		t.Fatal("expected CHECK constraint error for blank anchor_ref")
	}

	// Create a real file so VerifyEvidence checks OK -> MODIFIED -> MISSING.
	art := filepath.Join(td, "sample.txt")
	if err := os.WriteFile(art, []byte("hello evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := HashFileSHA256(art)
	if err != nil {
		t.Fatal(err)
	}
	rawSecret := "sk-ant-api03-" + "TESTFAKEKEY0123456789abcdefghijklmnopqrstuvwxyz"
	delta := GraphDelta{
		EvidenceFiles: []EvidenceFile{{Path: art, SHA256: digest, SizeBytes: 14, FileKind: "text"}},
		Nodes: []Node{
			{Kind: "file", Key: filepath.ToSlash(art), Label: "sample.txt", Meta: map[string]any{"secret": rawSecret, "note": "saw " + rawSecret, "nested": map[string]any{"token": rawSecret, "items": []string{rawSecret}}}},
			{Kind: "secret_fp", Key: "deadbeef01020304", Label: "anthropic_api_key"},
		},
		Edges: []EdgeInput{
			{SrcKind: "file", SrcKey: filepath.ToSlash(art), Rel: "contains_secret_fp", DstKind: "secret_fp", DstKey: "deadbeef01020304", EvidenceRef: "line:1"},
		},
		Facts: []FactInput{
			{
				RuleID:         "TEST-SECRET",
				Severity:       "CRITICAL",
				Title:          "Exposed key " + rawSecret,
				Detail:         "detail contained " + rawSecret,
				SourcePath:     art,
				EvidenceSHA256: digest,
				AnchorRef:      "line:1",
				Links:          []NodeRef{{Kind: "file", Key: filepath.ToSlash(art), Role: "source"}, {Kind: "secret_fp", Key: "deadbeef01020304", Role: "observable"}},
			},
		},
	}

	n, e, f, err := st.ApplyDelta(ctx, c.ID, runID, delta)
	if err != nil {
		t.Fatalf("ApplyDelta: %v", err)
	}
	if n != 2 || e != 1 || f != 1 {
		t.Fatalf("unexpected counts n=%d e=%d f=%d", n, e, f)
	}
	// Idempotent replay must not duplicate facts or edges.
	_, e2, f2, err := st.ApplyDelta(ctx, c.ID, runID, delta)
	if err != nil {
		t.Fatalf("ApplyDelta replay: %v", err)
	}
	if e2 != 0 || f2 != 0 {
		t.Fatalf("expected 0 new edges/facts on replay, got e=%d f=%d", e2, f2)
	}

	// Ensure zero raw secret bytes landed in snapshot or DB file.
	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		t.Fatalf("GetSnapshot: %v", err)
	}
	if strings.Contains(snap.Facts[0].Title, rawSecret) || strings.Contains(snap.Facts[0].Detail, rawSecret) {
		t.Fatal("raw secret leaked into snapshot fact")
	}
	if _, ok := snap.Nodes[0].Meta["secret"]; ok {
		t.Fatal("raw secret key should have been dropped from node meta")
	}
	dbBytes, rerr := os.ReadFile(dbPath)
	if rerr == nil && strings.Contains(string(dbBytes), rawSecret) {
		t.Fatal("raw secret bytes found on disk inside case.db")
	}

	// Verify evidence lifecycle: OK -> MODIFIED -> MISSING.
	vr, err := st.VerifyEvidence(ctx, c.ID)
	if err != nil || len(vr) != 1 || vr[0].Status != "OK" {
		t.Fatalf("expected OK verification, got %+v err=%v", vr, err)
	}
	_ = os.WriteFile(art, []byte("tampered!"), 0o600)
	vr, _ = st.VerifyEvidence(ctx, c.ID)
	if vr[0].Status != "MODIFIED" {
		t.Fatalf("expected MODIFIED, got %+v", vr)
	}
	_ = os.Remove(art)
	vr, _ = st.VerifyEvidence(ctx, c.ID)
	if vr[0].Status != "MISSING" {
		t.Fatalf("expected MISSING, got %+v", vr)
	}
}

func TestOpenReadOnlySpecialURIPaths(t *testing.T) {
	ctx := context.Background()
	td := filepath.Join(t.TempDir(), "case#1%demo")
	if err := os.MkdirAll(td, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(td, "audit#50%.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := st.CreateOrGetCase(ctx, "uri-test", td, ""); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly failed on special URI filename %q: %v", dbPath, err)
	}
	defer ro.Close()
	c, err := ro.GetDefaultCase(ctx)
	if err != nil || c.Name != "uri-test" {
		t.Fatalf("unexpected case from read-only DB: %+v err=%v", c, err)
	}
}
