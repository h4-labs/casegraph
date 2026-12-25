package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// secretPatterns matches high-confidence credential tokens before text enters SQLite or exports.
// Patterns deliberately avoid \b on the left because "_" is a word char in RE2, which would
// miss tokens embedded in identifiers or filenames (e.g. "drop_ghp_...", "KEY_AKIA...").
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)sk-ant-(?:api03|admin01)-[A-Za-z0-9\-_]{20,}`),
	regexp.MustCompile(`(?i)sk-ant-[A-Za-z0-9\-_]{20,}`),
	regexp.MustCompile(`sk-(?:proj|svcacct|admin)-[A-Za-z0-9\-_]{20,}`),
	regexp.MustCompile(`sk-or-v1-[A-Za-z0-9]{24,}`),
	regexp.MustCompile(`gsk_[A-Za-z0-9]{24,}`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])(sk-[A-Za-z0-9]{32,})`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?:[^A-Za-z0-9]|$)`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{24,}`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{24,})`),
	regexp.MustCompile(`glpat-[A-Za-z0-9\-_]{20,}`),
	regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{16,}`),
	regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])(hf_[A-Za-z0-9]{30,})`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{36})`),
	regexp.MustCompile(`pypi-[A-Za-z0-9_\-]{32,}`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])((?i:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{12,}=*)`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`),
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----.*?-----END [A-Z0-9 ]+ PRIVATE KEY-----`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----`),
}

// CanonicalSecretFP normalizes a credential SHA-256 fingerprint across all collectors
// (agentir emits 12-hex, betterleaks emits 64-hex, gitleaks emits raw values) so
// cross-tool correlation joins identical secrets deterministically.
func CanonicalSecretFP(fp string) string {
	s := strings.ToLower(strings.TrimSpace(fp))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) < 12 {
		return s
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return Fingerprint12(s)
		}
	}
	return s[:12]
}

// Fingerprint12 returns a stable 12-hex-character SHA-256 prefix matching agentir.
func Fingerprint12(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:6])
}

// Fingerprint16 returns a stable 16-hex-character SHA-256 prefix for deduplicating
// sensitive values or node keys without persisting raw secrets.
func Fingerprint16(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

// IsHexSHA256 reports whether s is a valid 64-character lowercase hex SHA-256 digest.
func IsHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ScrubText replaces high-confidence credential literals with SHA-256 fingerprint placeholders.
// When a pattern wraps the secret in boundary capture group 1, surrounding delimiters are preserved
// and only the secret token itself is hashed so fingerprints stay consistent across contexts.
func ScrubText(s string) string {
	if s == "" {
		return ""
	}
	out := s
	for _, re := range secretPatterns {
		if re.NumSubexp() >= 1 {
			out = replaceGroup1(out, re)
			continue
		}
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			return "[REDACTED:sha256:" + Fingerprint16(m) + "]"
		})
	}
	return out
}

func replaceGroup1(s string, re *regexp.Regexp) string {
	var b strings.Builder
	pos := 0
	changed := false
	for pos < len(s) {
		idx := re.FindStringSubmatchIndex(s[pos:])
		if idx == nil || len(idx) < 4 || idx[2] < 0 || idx[3] <= idx[2] {
			break
		}
		changed = true
		b.WriteString(s[pos : pos+idx[2]])
		b.WriteString("[REDACTED:sha256:")
		b.WriteString(Fingerprint16(s[pos+idx[2] : pos+idx[3]]))
		b.WriteByte(']')
		pos += idx[3]
	}
	if !changed {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

// TruncateUTF8 clips s to at most maxRunes Unicode runes while preserving valid UTF-8.
func TruncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

var reWSLPrefix = regexp.MustCompile(`(?i)^/+(?:wsl\.localhost|wsl\$)/[^/]+(/.*)$`)

// CleanTargetPath normalizes a file path to slash form for consistent graph keys
// while preserving drive letters or leading slashes. On Linux/WSL, Windows UNC
// prefixes pointing back into the distro (//wsl.localhost/<distro>/...) are stripped
// so Windows CLI outputs join with Linux CLI outputs on the same file entity.
func CleanTargetPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	slash := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(p, `\`, "/")))
	if runtime.GOOS == "linux" {
		if m := reWSLPrefix.FindStringSubmatch(slash); m != nil {
			return filepath.ToSlash(filepath.Clean(m[1]))
		}
	}
	return slash
}

// StripBasePrefix converts an absolute or UNC path rooted under base into a
// clean relative slash path (leaving paths outside base unchanged).
func StripBasePrefix(p, base string) string {
	cp := CleanTargetPath(p)
	cb := CleanTargetPath(base)
	if cp == "" || cb == "" {
		return cp
	}
	if strings.EqualFold(cp, cb) {
		return filepath.Base(cp)
	}
	prefix := strings.TrimSuffix(cb, "/") + "/"
	if len(cp) > len(prefix) && strings.EqualFold(cp[:len(prefix)], prefix) {
		return cp[len(prefix):]
	}
	return cp
}
