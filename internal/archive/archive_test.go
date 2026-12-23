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

	// Reject null byte and drive-letter member paths.
	if _, err := safeJoin(out, "sub/evil\x00.txt"); err == nil {
		t.Fatal("expected null-byte rejection")
	}
	if _, err := safeJoin(out, `C:\Windows\System32\evil.dll`); err == nil {
		t.Fatal("expected drive-letter rejection")
	}
}
