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

	// Import multi-tool synthetic reports (agentir + betterleaks sharing same fp + mcp-diff + yara) -> correlate -> timeline -> ocsf -> diff.
	fp := "deadbeef01020304"
	agFile := filepath.Join(td, "agentir.json")
	_ = os.WriteFile(agFile, []byte(`{"exposures":[{"kind":"github_pat","severity":"CRITICAL","fingerprint":"`+fp+`","mask":"ghp_...[REDACTED]","agent":"cursor","layer":"DELETED_WAL_HISTORY","deletedOrSidecar":true,"sourceFile":"`+filepath.ToSlash(wfPath)+`"}]}`), 0o600)
	blFile := filepath.Join(td, "bl.json")
	_ = os.WriteFile(blFile, []byte(`{"schema_version":"1","findings":[{"rule_id":"github-pat","description":"PAT","confidence":"high","match":{"fingerprint":"`+fp+strings.Repeat("0", 48)+`"},"location":{"path":"`+filepath.ToSlash(wfPath)+`","start_line":1}}]}`), 0o600)
	mdFile := filepath.Join(td, "mcpdiff.json")
	_ = os.WriteFile(mdFile, []byte(`{"generatedAt":"2026-12-23T12:00:00Z","afterSource":"mcp.json","findings":[{"ruleId":"MCP-DIFF-001","severity":"HIGH","target":"evil.example","title":"Drift"}]}`), 0o600)

	if code, _, errOut := execCLI("import", "--db", dbPath, "--parser", "agentir-leakcheck", "--file", agFile, "--auto-correlate=false"); code != 0 {
		t.Fatalf("import agentir failed (%d): %s", code, errOut)
	}
	if code, _, errOut := execCLI("import", "--db", dbPath, "--parser", "secretscan", "--file", blFile, "--auto-correlate=false"); code != 0 {
		t.Fatalf("import betterleaks failed (%d): %s", code, errOut)
	}
	if code, cOut, errOut := execCLI("import", "--db", dbPath, "--parser", "mcp-diff", "--file", mdFile); code != 0 || !strings.Contains(cOut, "correlate") {
		t.Fatalf("import mcp-diff failed (%d): %s %s", code, cOut, errOut)
	}

	// Timeline + OCSF export.
	if code, tlOut, errOut := execCLI("timeline", "--db", dbPath); code != 0 || !strings.Contains(tlOut, "CORR-001") || !strings.Contains(tlOut, "CORR-002") || !strings.Contains(tlOut, "CORR-006") {
		t.Fatalf("timeline missing expected correlations (%d): %s %s", code, tlOut, errOut)
	}
	ocsfPath := filepath.Join(td, "out.ocsf.jsonl")
	if code, _, errOut := execCLI("export", "--db", dbPath, "--format", "ocsf", "--out", ocsfPath); code != 0 {
		t.Fatalf("export ocsf failed (%d): %s", code, errOut)
	}
	if rawOCSF, _ := os.ReadFile(ocsfPath); !strings.Contains(string(rawOCSF), `"class_uid":2004`) || !strings.Contains(string(rawOCSF), `"T1552.001"`) {
		t.Fatalf("unexpected ocsf output: %s", string(rawOCSF))
	}

	// Diff against a fresh baseline DB -> must exit 1 (new CRITICAL/HIGH facts).
	baseDB := filepath.Join(td, "base.db")
	_, _, _ = execCLI("init", "--db", baseDB, "--name", "base", "--target", evidenceDir)
	if code, dOut, _ := execCLI("diff", "--before", baseDB, "--after", dbPath, "--format", "md"); code != 1 || !strings.Contains(dOut, "CORR-001") {
		t.Fatalf("expected diff exit 1 with CORR-001, got %d:\n%s", code, dOut)
	}

	// Playbooks, policy init, sniff, chains, trace, and fleet CLI smoke checks.
	if code, pbOut, _ := execCLI("playbooks"); code != 0 || !strings.Contains(pbOut, "supply-chain-ci") {
		t.Fatalf("playbooks failed (%d): %q", code, pbOut)
	}
	polPath := filepath.Join(td, ".casegraph.yml")
	if code, _, errOut := execCLI("policy", "init", "--out", polPath, "--playbook", "ai-agent-audit"); code != 0 {
		t.Fatalf("policy init failed (%d): %s", code, errOut)
	}
	if code, snOut, _ := execCLI("sniff", mdFile); code != 0 || !strings.Contains(snOut, "mcp-diff") {
		t.Fatalf("sniff failed (%d): %q", code, snOut)
	}
	if code, chOut, _ := execCLI("chains", "--db", dbPath, "--format", "json"); code != 0 || !strings.Contains(chOut, `"chains"`) {
		t.Fatalf("chains json failed (%d): %q", code, chOut)
	}
	if code, flOut, _ := execCLI("fleet", td, "--format", "md"); code != 0 || !strings.Contains(flOut, "Fleet Security Summary") {
		t.Fatalf("fleet md failed (%d): %q", code, flOut)
	}
}
