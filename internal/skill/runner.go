package skill

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
)

const MaxCaptureBytes = 32 << 20 // 32 MiB cap per stdout/stderr/output file

// ExecResult captures deterministic provenance for one CLI invocation.
type ExecResult struct {
	BinaryPath   string
	BinarySHA256 string
	Args         []string
	ExitCode     int
	Status       string // OK | UNAVAILABLE | ERROR | TIMEOUT | SKIPPED
	Output       []byte
	StdoutSHA256 string
	StderrSHA256 string
	Truncated    bool
	ErrorText    string
	StartedAt    string
	FinishedAt   string
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - int64(l.buf.Len())
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > rem {
		l.truncated = true
		l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

// Run executes a validated non-builtin skill directly via exec.CommandContext (no shell).
func Run(parent context.Context, sp Spec, targetPath, caseDir string) ExecResult {
	res := ExecResult{
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	bin := sp.ResolveBinary()
	if bin == "" {
		res.Status = "UNAVAILABLE"
		res.ErrorText = fmt.Sprintf("binary not found (%s); %s", strings.Join(sp.Binaries, ", "), sp.InstallHint)
		res.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		return res
	}
	res.BinaryPath = bin
	if h, err := store.HashFileSHA256(bin); err == nil {
		res.BinarySHA256 = h
	}

	var tmpDir, tmpOut string
	if sp.OutputMode == "file" {
		var err error
		tmpDir, err = os.MkdirTemp("", "casegraph-*")
		if err != nil {
			res.Status = "ERROR"
			res.ErrorText = fmt.Sprintf("create temp dir: %v", err)
			res.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			return res
		}
		defer os.RemoveAll(tmpDir)
		ext := sp.OutputExt
		if ext == "" {
			ext = ".json"
		}
		tmpOut = filepath.Join(tmpDir, "output"+ext)
	}

	args := make([]string, 0, len(sp.Args))
	for _, a := range sp.Args {
		switch a {
		case "{{target}}":
			args = append(args, targetPath)
		case "{{tmp_out}}":
			args = append(args, tmpOut)
		case "{{case_dir}}":
			args = append(args, caseDir)
		default:
			args = append(args, a)
		}
	}
	res.Args = args

	ctx, cancel := context.WithTimeout(parent, time.Duration(sp.TimeoutSeconds)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 3 * time.Second
	stdout := &limitedBuffer{max: MaxCaptureBytes}
	stderr := &limitedBuffer{max: MaxCaptureBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	res.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	res.Truncated = stdout.truncated || stderr.truncated
	if res.Truncated && res.ErrorText == "" {
		res.ErrorText = fmt.Sprintf("output truncated at %d byte cap", MaxCaptureBytes)
	}

	outSum := sha256.Sum256(stdout.buf.Bytes())
	errSum := sha256.Sum256(stderr.buf.Bytes())
	res.StdoutSHA256 = hex.EncodeToString(outSum[:])
	res.StderrSHA256 = hex.EncodeToString(errSum[:])

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.Status = "TIMEOUT"
		res.ExitCode = -1
		res.ErrorText = fmt.Sprintf("timed out after %ds", sp.TimeoutSeconds)
		return res
	}

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			res.Status = "ERROR"
			res.ExitCode = -1
			res.ErrorText = err.Error()
			return res
		}
	}
	res.ExitCode = exitCode

	if !sp.AllowsExit(exitCode) {
		res.Status = "ERROR"
		msg := strings.TrimSpace(stderr.buf.String())
		if msg == "" {
			msg = fmt.Sprintf("unexpected exit code %d", exitCode)
		}
		res.ErrorText = msg
		return res
	}

	if sp.OutputMode == "file" {
		data, rerr := readFileCapped(tmpOut, MaxCaptureBytes)
		if rerr != nil {
			res.Status = "ERROR"
			res.ErrorText = fmt.Sprintf("read output file: %v", rerr)
			return res
		}
		fSum := sha256.Sum256(data)
		res.StdoutSHA256 = hex.EncodeToString(fSum[:])
		res.Output = data
	} else {
		if stdout.truncated {
			res.Status = "ERROR"
			if res.ErrorText == "" {
				res.ErrorText = fmt.Sprintf("stdout truncated at %d byte cap", MaxCaptureBytes)
			}
			return res
		}
		res.Output = stdout.buf.Bytes()
	}
	res.Status = "OK"
	return res
}

func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("output file exceeds %d bytes", maxBytes)
	}
	return data, nil
}
