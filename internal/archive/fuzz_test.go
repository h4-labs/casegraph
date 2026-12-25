package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzSafeJoin(f *testing.F) {
	f.Add("sub/report.json")
	f.Add("../../etc/passwd")
	f.Add(`C:\Windows\System32\cmd.exe`)
	f.Add("a/b\x00/c")
	f.Add("./ok.log")
	base := f.TempDir()
	f.Fuzz(func(t *testing.T, member string) {
		_, _ = safeJoin(base, member)
	})
}

func FuzzExtractTarGz(f *testing.F) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(`{"ok":true}`)
	_ = tw.WriteHeader(&tar.Header{Name: "sub/ev.json", Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	f.Add(buf.Bytes())
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			return
		}
		dir := t.TempDir()
		tgz := filepath.Join(dir, "in.tar.gz")
		dst := filepath.Join(dir, "out")
		if err := os.WriteFile(tgz, data, 0o600); err != nil {
			return
		}
		_, _ = ExtractSafe(tgz, dst)
		// Verify no extracted entry escaped dst via symlink or traversal.
		absDst, _ := filepath.Abs(dst)
		_ = filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			absP, _ := filepath.Abs(p)
			if absP != absDst && !strings.HasPrefix(absP, absDst+string(os.PathSeparator)) {
				t.Fatalf("extracted path %q escaped dst %q", absP, absDst)
			}
			if d.Type()&os.ModeSymlink != 0 {
				t.Fatalf("unexpected symlink extracted at %q", p)
			}
			return nil
		})
	})
}
