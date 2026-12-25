package archive

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxFiles       = 2000
	MaxEntries     = 10000
	MaxSingleBytes = 32 * 1024 * 1024
	MaxTotalBytes  = 256 * 1024 * 1024
)

// IsSupported reports whether path looks like a supported triage archive (.zip, .tar.gz, .tgz).
func IsSupported(path string) bool {
	low := strings.ToLower(path)
	return strings.HasSuffix(low, ".zip") || strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
}

// ExtractSafe unpacks a .zip, .tar.gz, or .tgz archive into dstDir with strict bounds
// against zip-slip traversal, symlinks, device nodes, and decompression bombs.
func ExtractSafe(archivePath, dstDir string) (int, error) {
	low := strings.ToLower(archivePath)
	if strings.HasSuffix(low, ".zip") {
		return extractZip(archivePath, dstDir)
	}
	if strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz") {
		return extractTarGz(archivePath, dstDir)
	}
	return 0, fmt.Errorf("unsupported archive format: %s", archivePath)
}

func safeJoin(base, name string) (string, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", errors.New("null byte in archive member path")
	}
	clean := filepath.Clean(strings.ReplaceAll(name, `\`, "/"))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, `\`) || filepath.IsAbs(clean) || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", errors.New("unsafe archive member path")
	}
	if strings.ContainsRune(clean, ':') {
		return "", errors.New("drive path or NTFS alternate data stream in archive")
	}
	full := filepath.Join(base, clean)
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("archive path escapes destination")
	}
	return full, nil
}

func extractZip(path, dstDir string) (int, error) {
	r, err := zip.OpenReader(path)
	if err != nil {
		return 0, err
	}
	defer r.Close()

	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return 0, err
	}
	var total int64
	count := 0
	entries := 0
	for _, f := range r.File {
		entries++
		if entries > MaxEntries {
			return count, fmt.Errorf("archive exceeds max entry count (%d)", MaxEntries)
		}
		if f.FileInfo().IsDir() || f.Mode()&os.ModeType != 0 {
			continue
		}
		if count >= MaxFiles {
			return count, fmt.Errorf("archive exceeds max file count (%d)", MaxFiles)
		}
		outPath, serr := safeJoin(absDst, f.Name)
		if serr != nil {
			return count, serr
		}
		rc, oerr := f.Open()
		if oerr != nil {
			return count, oerr
		}
		written, werr := writeBoundedFile(absDst, outPath, rc, MaxSingleBytes, MaxTotalBytes-total)
		_ = rc.Close()
		if werr != nil {
			return count, werr
		}
		total += written
		count++
	}
	return count, nil
}

func extractTarGz(path, dstDir string) (int, error) {
	fh, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer fh.Close()
	gz, err := gzip.NewReader(fh)
	if err != nil {
		return 0, err
	}
	defer gz.Close()
	// Bound total decompressed bytes including skipped non-regular entries and headers.
	tr := tar.NewReader(io.LimitReader(gz, MaxTotalBytes*2+1))

	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return 0, err
	}
	var total int64
	count := 0
	entries := 0
	for {
		hdr, herr := tr.Next()
		if herr == io.EOF {
			break
		}
		if herr != nil {
			return count, herr
		}
		entries++
		if entries > MaxEntries {
			return count, fmt.Errorf("archive exceeds max entry count (%d)", MaxEntries)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue // skip dirs, symlinks, hardlinks, FIFOs, device nodes
		}
		if count >= MaxFiles {
			return count, fmt.Errorf("archive exceeds max file count (%d)", MaxFiles)
		}
		outPath, serr := safeJoin(absDst, hdr.Name)
		if serr != nil {
			return count, serr
		}
		written, werr := writeBoundedFile(absDst, outPath, tr, MaxSingleBytes, MaxTotalBytes-total)
		if werr != nil {
			return count, werr
		}
		total += written
		count++
	}
	return count, nil
}

func ensureNoSymlinkParents(absDst, outPath string) error {
	rel, err := filepath.Rel(absDst, filepath.Dir(outPath))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errors.New("archive parent escapes destination")
	}
	cur := absDst
	if rel != "." {
		for _, part := range strings.Split(rel, string(os.PathSeparator)) {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			info, lerr := os.Lstat(cur)
			if lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				return errors.New("refusing to traverse existing symlink directory")
			}
		}
	}
	return nil
}

func writeBoundedFile(absDst, outPath string, src io.Reader, singleMax, remaining int64) (int64, error) {
	limit := singleMax
	if remaining < limit {
		limit = remaining
	}
	if limit < 0 {
		return 0, errors.New("archive exceeds total unpacked size limit")
	}
	if err := ensureNoSymlinkParents(absDst, outPath); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return 0, err
	}
	if err := ensureNoSymlinkParents(absDst, outPath); err != nil {
		return 0, err
	}
	if info, lerr := os.Lstat(outPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("refusing to extract over existing symlink")
	}
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(src, limit+1))
	cerr := out.Close()
	if err != nil {
		_ = os.Remove(outPath)
		return n, err
	}
	if cerr != nil {
		_ = os.Remove(outPath)
		return n, cerr
	}
	if n > limit {
		_ = os.Remove(outPath)
		return n, fmt.Errorf("archive member %s exceeds size limit", filepath.Base(outPath))
	}
	return n, nil
}
