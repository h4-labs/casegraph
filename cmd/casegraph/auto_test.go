package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReorderAutoArgs(t *testing.T) {
	in := []string{"./target", "--out-dir", "out", "--playbook", "supply-chain-ci", "--fail-on-chain", "HIGH", "--run-tools=false"}
	got := reorderAutoArgs(in)
	want := []string{"--out-dir", "out", "--playbook", "supply-chain-ci", "--fail-on-chain", "HIGH", "--run-tools=false", "./target"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAutoArchiveBaselineIdempotency(t *testing.T) {
	td := t.TempDir()
	tgz := filepath.Join(td, "bundle.tar.gz")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	files := map[string]string{
		"sast.json": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"opengrep","rules":[{"id":"sqli","defaultConfiguration":{"level":"error"}}]}},"results":[{"ruleId":"sqli","message":{"text":"sql injection"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/app.js"},"region":{"startLine":12}}}]}]}]}`,
		"ids.log":   `{"timestamp":"2026-12-23T10:00:00.000000+0000","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"203.0.113.42","dest_port":443,"alert":{"signature_id":2049,"signature":"ET Beacon","severity":1}}` + "\n",
		"dns.log":   `{"ts":1798020000.0,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.42","query":"beacon.example","answers":["203.0.113.42"]}` + "\n",
	}
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gw.Close()
	if err := os.WriteFile(tgz, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	out1 := filepath.Join(td, "out1")
	out2 := filepath.Join(td, "out2")
	var stdout1, stderr1, stdout2, stderr2 bytes.Buffer
	if rc := cmdAuto([]string{tgz, "--out-dir", out1, "--run-tools=false"}, &stdout1, &stderr1); rc != 0 {
		t.Fatalf("run1 failed rc=%d stderr=%s", rc, stderr1.String())
	}
	if rc := cmdAuto([]string{tgz, "--out-dir", out2, "--baseline", filepath.Join(out1, "case.db"), "--fail-on-chain", "LOW", "--run-tools=false"}, &stdout2, &stderr2); rc != 0 {
		t.Fatalf("baseline run2 failed rc=%d\nstdout=%s\nstderr=%s", rc, stdout2.String(), stderr2.String())
	}
	if !strings.Contains(stdout2.String(), "new=0 resolved=0") {
		t.Fatalf("expected deterministic baseline new=0 resolved=0, got:\n%s", stdout2.String())
	}
	// Verify ephemeral temp extraction paths never leaked into summary.json.
	sumBytes, err := os.ReadFile(filepath.Join(out1, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sumBytes), "casegraph-archive-") {
		t.Fatalf("ephemeral archive extraction path leaked into summary.json:\n%s", string(sumBytes))
	}
}

func TestAutoDirectoryNormalizesRelativePathsAndVerifyPasses(t *testing.T) {
	td := t.TempDir()
	wfDir := filepath.Join(td, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: ci\non: push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"agenttap","rules":[{"id":"SCAN-SEC-001","defaultConfiguration":{"level":"error"}}]}},"results":[{"ruleId":"SCAN-SEC-001","message":{"text":"secret"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":".mcp.json"}}}]}]}]}`
	if err := os.WriteFile(filepath.Join(td, "agenttap.sarif.json"), []byte(sarif), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	var stdout, stderr bytes.Buffer
	if rc := cmdAuto([]string{td, "--out-dir", out, "--run-tools=false"}, &stdout, &stderr); rc != 0 {
		t.Fatalf("auto dir failed rc=%d stderr=%s", rc, stderr.String())
	}
	sumBytes, err := os.ReadFile(filepath.Join(out, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sumBytes), `"source_path": "`+filepath.ToSlash(td)) ||
		strings.Contains(string(sumBytes), `"key": "`+filepath.ToSlash(td)) {
		t.Fatalf("absolute directory path leaked into normalized fact/node keys:\n%s", string(sumBytes))
	}
	if !strings.Contains(string(sumBytes), `"workflow": 1`) {
		t.Fatalf("expected relative .github/workflows/ci.yml to register as workflow node:\n%s", string(sumBytes))
	}
	var vOut, vErr bytes.Buffer
	if rc := cmdVerify([]string{"--db", filepath.Join(out, "case.db")}, &vOut, &vErr); rc != 0 {
		t.Fatalf("verify failed on normalized relative paths rc=%d out=%s err=%s", rc, vOut.String(), vErr.String())
	}
}
