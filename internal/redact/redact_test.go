package redact

import (
	"strings"
	"testing"
)

func TestScrubTextRedactsKnownSecrets(t *testing.T) {
	samples := []string{
		"sk-ant-api03-" + "TESTFAKEKEY0123456789abcdefghijklmnopqrstuvwxyz",
		"sk-proj-" + "1234567890abcdefghijklmnopqrstuvwxyz123456",
		"AKIA" + "IOSFODNN7EXAMPLE",
		"ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz",
		"xoxb-" + "123456789012-123456789012-abcdefghijklmnopqrstuvwx",
	}
	input := "found keys: " + strings.Join(samples, " , ")
	got := ScrubText(input)
	for _, raw := range samples {
		if strings.Contains(got, raw) {
			t.Fatalf("raw secret leaked in ScrubText output: %q -> %q", raw, got)
		}
	}
	if !strings.Contains(got, "[REDACTED:sha256:") {
		t.Fatalf("expected fingerprint placeholder in %q", got)
	}
}

func TestIsHexSHA256(t *testing.T) {
	valid := strings.Repeat("a0", 32)
	if !IsHexSHA256(valid) {
		t.Fatalf("expected valid digest: %s", valid)
	}
	for _, bad := range []string{"", "abc", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if IsHexSHA256(bad) {
			t.Fatalf("expected invalid digest: %q", bad)
		}
	}
}

func TestTruncateUTF8(t *testing.T) {
	s := "héllo🌍world"
	got := TruncateUTF8(s, 6)
	if got != "héllo🌍" {
		t.Fatalf("unexpected truncation: %q", got)
	}
}
