package skill

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseSpecValidation(t *testing.T) {
	good := `
id: zizmor
name: zizmor
version: "1.33.1"
description: Audit GitHub Actions workflows offline
category: ci-supply-chain
binaries: [zizmor]
args: ["--offline", "--format", "json", "{{target}}"]
parser: zizmor
ok_exit_codes: [0, 1]
timeout_seconds: 60
`
	sp, err := ParseSpec([]byte(good), "zizmor.yaml")
	if err != nil {
		t.Fatalf("expected valid spec, got %v", err)
	}
	if !sp.AllowsExit(1) || sp.AllowsExit(2) {
		t.Fatalf("unexpected AllowsExit behavior")
	}

	cases := []struct {
		name string
		yaml string
	}{
		{"unknown field", "id: x\nname: x\nparser: zizmor\nbinaries: [x]\nbogus: 1\n"},
		{"path in binary", "id: x\nname: x\nparser: zizmor\nbinaries: [../bin/sh]\n"},
		{"bad placeholder", "id: x\nname: x\nparser: zizmor\nbinaries: [zizmor]\nargs: [\"{{cmd}}\"]\n"},
		{"unknown parser", "id: x\nname: x\nparser: eval\nbinaries: [x]\n"},
		{"file mode missing tmp_out", "id: x\nname: x\nparser: zizmor\nbinaries: [zizmor]\noutput_mode: file\nargs: [\"{{target}}\"]\n"},
		{"bad id uppercase", "id: BadID\nname: x\nparser: zizmor\nbinaries: [zizmor]\n"},
		{"bad timeout", "id: ok\nname: x\nparser: zizmor\nbinaries: [zizmor]\ntimeout_seconds: 9999\n"},
		{"bad output_ext traversal", "id: ok\nname: x\nparser: zizmor\nbinaries: [zizmor]\noutput_mode: file\noutput_ext: \"/../../evil\"\nargs: [\"{{tmp_out}}\"]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSpec([]byte(tc.yaml), tc.name+".yaml"); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestRunUnavailableBinary(t *testing.T) {
	sp := Spec{
		ID:             "missing-tool",
		Name:           "Missing",
		Parser:         "casegraph-jsonl",
		Binaries:       []string{"definitely-not-installed-casegraph-xyz"},
		Args:           []string{"{{target}}"},
		OutputMode:     "stdout",
		OKExitCodes:    []int{0},
		TimeoutSeconds: 5,
		InstallHint:    "install from vendor",
	}
	res := Run(context.Background(), sp, t.TempDir(), t.TempDir())
	if res.Status != "UNAVAILABLE" || !strings.Contains(res.ErrorText, "install from vendor") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestRunStdoutFileAndTimeout(t *testing.T) {
	td := t.TempDir()
	// Compile a tiny cross-platform Go helper binary so tests work on Linux, macOS, and Windows.
	src := filepath.Join(td, "helper.go")
	helper := filepath.Join(td, "cghelper")
	if runtime.GOOS == "windows" {
		helper += ".exe"
	}
	code := `package main
import ("fmt"; "os"; "time")
func main() {
	switch os.Args[1] {
	case "stdout":
		fmt.Println("{\"type\":\"node\",\"kind\":\"domain\",\"key\":\"a.example\"}")
	case "file":
		_ = os.WriteFile(os.Args[2], []byte("[]"), 0o600)
	case "fail":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(7)
	case "sleep":
		time.Sleep(5 * time.Second)
	}
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", helper, src).CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v: %s", err, string(out))
	}

	binName := filepath.Base(helper)
	base := Spec{
		ID:             "helper",
		Name:           "Helper",
		Parser:         "casegraph-jsonl",
		Binaries:       []string{binName},
		ExtraSearchDir: []string{td},
		OKExitCodes:    []int{0},
		TimeoutSeconds: 10,
	}

	// stdout mode
	s1 := base
	s1.Args = []string{"stdout"}
	s1.OutputMode = "stdout"
	r1 := Run(context.Background(), s1, td, td)
	if r1.Status != "OK" || !strings.Contains(string(r1.Output), "a.example") || len(r1.BinarySHA256) != 64 || len(r1.StdoutSHA256) != 64 {
		t.Fatalf("stdout run unexpected: %+v", r1)
	}

	// file mode
	s2 := base
	s2.Args = []string{"file", "{{tmp_out}}"}
	s2.OutputMode = "file"
	s2.OutputExt = ".json"
	r2 := Run(context.Background(), s2, td, td)
	if r2.Status != "OK" || string(r2.Output) != "[]" {
		t.Fatalf("file run unexpected: %+v", r2)
	}

	// disallowed exit code -> ERROR
	s3 := base
	s3.Args = []string{"fail"}
	s3.OutputMode = "stdout"
	r3 := Run(context.Background(), s3, td, td)
	if r3.Status != "ERROR" || r3.ExitCode != 7 || !strings.Contains(r3.ErrorText, "boom") {
		t.Fatalf("fail run unexpected: %+v", r3)
	}

	// timeout -> TIMEOUT
	s4 := base
	s4.Args = []string{"sleep"}
	s4.OutputMode = "stdout"
	s4.TimeoutSeconds = 1
	r4 := Run(context.Background(), s4, td, td)
	if r4.Status != "TIMEOUT" {
		t.Fatalf("timeout run unexpected: %+v", r4)
	}
}
