package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave56CLICorrelateTraceDiffTimeline(t *testing.T) {
	dir := t.TempDir()
	dbA := filepath.Join(dir, "a.db")
	dbB := filepath.Join(dir, "b.db")
	evPath := filepath.Join(dir, "suricata.json")
	evBody := `{"timestamp":"2026-12-25T01:00:00Z","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"203.0.113.42","dest_port":443,"alert":{"signature_id":1001,"signature":"Suspicious C2","category":"Trojan","severity":1}}` + "\n"
	if err := os.WriteFile(evPath, []byte(evBody), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if rc := cmdInit([]string{"--db", dbA, "--name", "base", "--target", dir}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdInit dbA failed (%d): %s", rc, errBuf.String())
	}
	if rc := cmdInit([]string{"--db", dbB, "--name", "curr", "--target", dir}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdInit dbB failed (%d): %s", rc, errBuf.String())
	}
	if rc := cmdImport([]string{"--db", dbB, "--parser", "suricata-eve", "--file", evPath}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdImport failed (%d): %s", rc, errBuf.String())
	}

	out.Reset()
	if rc := cmdCorrelate([]string{"--db", dbB}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdCorrelate failed (%d): %s", rc, errBuf.String())
	}

	// Trace: missing entity returns exit 2; json & text succeed.
	errBuf.Reset()
	if rc := cmdTrace([]string{"--db", dbB}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected cmdTrace exit 2 without --entity, got %d", rc)
	}
	out.Reset()
	if rc := cmdTrace([]string{"--db", dbB, "--entity", "ip:203.0.113.42", "--depth", "2", "--format", "json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdTrace json failed (%d): %s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "203.0.113.42") {
		t.Fatalf("expected traced IP in json output: %s", out.String())
	}
	out.Reset()
	if rc := cmdTrace([]string{"--db", dbB, "--entity", "ip:203.0.113.42", "--depth", "1", "--format", "text"}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdTrace text failed (%d): %s", rc, errBuf.String())
	}

	// Timeline markdown output.
	out.Reset()
	if rc := cmdTimeline([]string{"--db", dbB, "--format", "md"}, &out, &errBuf); rc != 0 {
		t.Fatalf("cmdTimeline md failed (%d): %s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "# Incident Timeline") {
		t.Fatalf("expected markdown timeline header, got %s", out.String())
	}

	// Diff: invalid --format returns exit 2; json & md succeed (exit 0 or 1 when new HIGH/CRIT).
	errBuf.Reset()
	if rc := cmdDiff([]string{"--before", dbA, "--after", dbB, "--format", "bogus"}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected cmdDiff exit 2 for bogus --format, got %d", rc)
	}
	out.Reset()
	if rc := cmdDiff([]string{"--before", dbA, "--after", dbB, "--format", "json"}, &out, &errBuf); rc != 0 && rc != 1 {
		t.Fatalf("cmdDiff json failed (%d): %s", rc, errBuf.String())
	}
	out.Reset()
	if rc := cmdDiff([]string{"--before", dbA, "--after", dbB, "--format", "md"}, &out, &errBuf); rc != 0 && rc != 1 {
		t.Fatalf("cmdDiff md failed (%d): %s", rc, errBuf.String())
	}
}
