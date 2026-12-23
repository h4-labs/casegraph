package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEndLifecycleAndVerify(t *testing.T) {
	td := t.TempDir()
	evidenceDir := filepath.Join(td, "evidence")
	wfDir := filepath.Join(evidenceDir, ".github", "workflows")
	agentDir := filepath.Join(evidenceDir, ".claude")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wfPath := filepath.Join(wfDir, "ci.yml")
	if err := os.WriteFile(wfPath, []byte("name: ci\non: push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "history.jsonl"), []byte(`{"msg":"note"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(td, "case.db")

	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	if code, _, errOut := execCLI("skills", "validate"); code != 0 {
		t.Fatalf("skills validate failed (%d): %s", code, errOut)
	}
	if code, _, errOut := execCLI("init", "--db", dbPath, "--name", "e2e-demo", "--target", evidenceDir); code != 0 {
		t.Fatalf("init failed (%d): %s", code, errOut)
	}
	if code, out, errOut := execCLI("run", "--db", dbPath, "--skill", "builtin-inventory"); code != 0 {
		t.Fatalf("run builtin-inventory failed (%d): %s %s", code, out, errOut)
	}

	// Verify baseline passes.
	if code, out, errOut := execCLI("verify", "--db", dbPath); code != 0 {
		t.Fatalf("verify expected 0, got %d: %s %s", code, out, errOut)
	}

	// Status JSON reports 2 evidence files.
	code, out, errOut := execCLI("status", "--db", dbPath, "--format", "json")
	if code != 0 {
		t.Fatalf("status failed (%d): %s", code, errOut)
	}
	var sum map[string]any
	if err := json.Unmarshal([]byte(out), &sum); err != nil || sum["evidence_count"] != float64(2) {
		t.Fatalf("unexpected status JSON: %s (err=%v)", out, err)
	}

	// Plan recommends downstream skills matching discovered artifacts.
	if code, planOut, _ := execCLI("plan", "--db", dbPath); code != 0 || !strings.Contains(planOut, "zizmor") {
		t.Fatalf("expected zizmor in deterministic plan, got code=%d out=%q", code, planOut)
	}

	// Export SARIF 2.1.0 & Markdown cleanly.
	sarifPath := filepath.Join(td, "out.sarif.json")
	if code, _, errOut := execCLI("export", "--db", dbPath, "--format", "sarif", "--out", sarifPath); code != 0 {
		t.Fatalf("export sarif failed (%d): %s", code, errOut)
	}
	rawSarif, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(rawSarif), `"2.1.0"`) {
		t.Fatalf("invalid sarif output: %v", err)
	}

	// Tamper one file -> verify MUST exit 1 and report MODIFIED.
	if err := os.WriteFile(wfPath, []byte("name: ci-tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, vOut, _ := execCLI("verify", "--db", dbPath); code != 1 || !strings.Contains(vOut, "MODIFIED") {
		t.Fatalf("expected exit 1 + MODIFIED after tamper, got code=%d out=%q", code, vOut)
	}
}
