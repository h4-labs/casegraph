package redact

import (
	"testing"
	"unicode/utf8"
)

func FuzzScrubAndPaths(f *testing.F) {
	f.Add("sha256:ABCDEF0123456789abcdef01", `//wsl.localhost/kali-linux/tmp/a/../b`, `/tmp`, 12)
	f.Add("token=ghp_0123456789abcdef0123456789abcdef0123", `C:\Users\dev\a\b.txt`, `C:\Users\dev`, 5)
	f.Fuzz(func(t *testing.T, input, path, base string, maxRunes int) {
		if len(input) > 16384 || len(path) > 4096 || len(base) > 4096 {
			return
		}
		_ = ScrubText(input)
		_ = CanonicalSecretFP(input)
		_ = IsHexSHA256(input)
		_ = CleanTargetPath(path)
		_ = StripBasePrefix(path, base)
		if utf8.ValidString(input) && maxRunes >= -10 && maxRunes <= 256 {
			out := TruncateUTF8(input, maxRunes)
			if !utf8.ValidString(out) {
				t.Fatalf("TruncateUTF8 emitted invalid UTF-8 from valid input")
			}
		}
	})
}
