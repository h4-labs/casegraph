package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractZipAndRejectTraversal(t *testing.T) {
	td := t.TempDir()
	zp := filepath.Join(td, "ok.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("sub/report.json")
	_, _ = w.Write([]byte(`{"ok":true}`))
	_ = zw.Close()
	if err := os.WriteFile(zp, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(td, "out")
	n, err := ExtractSafe(zp, out)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 extracted file, got n=%d err=%v", n, err)
	}

	// Malicious zip-slip member must be rejected.
	bad := filepath.Join(td, "bad.zip")
	buf.Reset()
	zw = zip.NewWriter(&buf)
	w, _ = zw.Create("../../evil.txt")
	_, _ = w.Write([]byte("nope"))
	_ = zw.Close()
	_ = os.WriteFile(bad, buf.Bytes(), 0o600)
	if _, err := ExtractSafe(bad, filepath.Join(td, "out2")); err == nil {
		t.Fatal("expected zip-slip traversal error")
	}

	// Tar.gz happy path + symlink skip.
	tg := filepath.Join(td, "ok.tar.gz")
	buf.Reset()
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	body := []byte(`{"event_type":"alert"}`)
	_ = tw.WriteHeader(&tar.Header{Name: "ids/eve.json", Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gw.Close()
	_ = os.WriteFile(tg, buf.Bytes(), 0o600)
	n, err = ExtractSafe(tg, filepath.Join(td, "out3"))
	if err != nil || n != 1 {
		t.Fatalf("expected 1 regular file extracted from tar.gz (symlink skipped), got n=%d err=%v", n, err)
	}

	// Reject null byte, drive-letter, and Windows UNC paths; permit legitimate "..meta/ok.txt".
	if _, err := safeJoin(out, "sub/evil\x00.txt"); err == nil {
		t.Fatal("expected null-byte rejection")
	}
	if _, err := safeJoin(out, `C:\Windows\System32\evil.dll`); err == nil {
		t.Fatal("expected drive-letter rejection")
	}
	if _, err := safeJoin(out, `\\server\share\evil.txt`); err == nil {
		t.Fatal("expected UNC path rejection")
	}
	if _, err := safeJoin(out, `sub/file.txt:zone`); err == nil {
		t.Fatal("expected NTFS alternate data stream rejection")
	}
	if _, err := safeJoin(out, "..meta/ok.txt"); err != nil {
		t.Fatalf("expected legitimate ..meta directory to be allowed, got: %v", err)
	}

	// Reject extracting through a pre-existing symlinked parent directory.
	outsideDir := filepath.Join(td, "outside_dir")
	_ = os.MkdirAll(outsideDir, 0o700)
	symParentRoot := filepath.Join(td, "symparent")
	_ = os.MkdirAll(symParentRoot, 0o700)
	if err := os.Symlink(outsideDir, filepath.Join(symParentRoot, "esc")); err == nil {
		if _, err := writeBoundedFile(symParentRoot, filepath.Join(symParentRoot, "esc", "pwn.txt"), bytes.NewReader([]byte("x")), 100, 100); err == nil {
			t.Fatal("expected error refusing extraction through symlinked parent directory")
		}
	}

	// Reject extracting over a pre-existing symlink and remove oversized partial output.
	symDir := filepath.Join(td, "symout")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(td, "victim.txt")
	_ = os.WriteFile(targetFile, []byte("keep"), 0o600)
	if err := os.Symlink(targetFile, filepath.Join(symDir, "linked.txt")); err == nil {
		if _, err := writeBoundedFile(symDir, filepath.Join(symDir, "linked.txt"), bytes.NewReader([]byte("overwrite")), 100, 100); err == nil {
			t.Fatal("expected error refusing overwrite of existing symlink")
		}
		got, _ := os.ReadFile(targetFile)
		if string(got) != "keep" {
			t.Fatalf("symlink target was modified: %q", string(got))
		}
	}
	overPath := filepath.Join(symDir, "oversized.bin")
	if _, err := writeBoundedFile(symDir, overPath, bytes.NewReader(bytes.Repeat([]byte("A"), 20)), 10, 100); err == nil {
		t.Fatal("expected size limit error")
	}
	if _, err := os.Stat(overPath); !os.IsNotExist(err) {
		t.Fatalf("expected oversized partial file to be removed, stat err=%v", err)
	}
}
