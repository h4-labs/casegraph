package fleet

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestAggregate_SkipsUnrelatedSQLiteWithoutMutation(t *testing.T) {
	dir := t.TempDir()
	otherDB := filepath.Join(dir, "unrelated.db")
	db, err := sql.Open("sqlite", otherDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) VALUES ('hello');`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	rep, err := Aggregate(context.Background(), []string{otherDB})
	if err != nil {
		t.Fatalf("Aggregate returned unexpected error: %v", err)
	}
	if len(rep.Cases) != 0 || len(rep.SkippedDBs) != 1 {
		t.Fatalf("expected unrelated DB skipped cleanly, got cases=%d skipped=%d", len(rep.Cases), len(rep.SkippedDBs))
	}
	for _, sidecar := range []string{otherDB + "-wal", otherDB + "-shm"} {
		if _, err := os.Stat(sidecar); err == nil {
			t.Fatalf("read-only Aggregate created sidecar file %s", sidecar)
		}
	}
	check, err := sql.Open("sqlite", otherDB)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var cnt int
	if err := check.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='cases'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("read-only Aggregate mutated unrelated DB schema (cases table count=%d)", cnt)
	}
}
