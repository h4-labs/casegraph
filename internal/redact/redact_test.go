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
		"hf_" + strings.Repeat("aB3", 11),
		"npm_" + strings.Repeat("Z9", 18),
		"pypi-" + strings.Repeat("AgEIcHlwaS5vcmc", 3),
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAAFAKEKEYDATA\n-----END " + "OPENSSH PRIVATE KEY-----",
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

	// Regression: "_" is a word char in RE2; tokens embedded in filenames/identifiers must still redact.
	ghTok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	awsTok := "AKIA" + "IOSFODNN7EXAMPLE"
	embedded := "drop_" + ghTok + ".txt KEY_" + awsTok + "_END"
	eg := ScrubText(embedded)
	if strings.Contains(eg, ghTok) || strings.Contains(eg, awsTok) {
		t.Fatalf("underscore-adjacent token leaked in ScrubText: %q", eg)
	}
	wantGH := "drop_[REDACTED:sha256:" + Fingerprint16(ghTok) + "].txt"
	if !strings.Contains(eg, wantGH) {
		t.Fatalf("expected delimiter-preserving consistent fingerprint %q, got %q", wantGH, eg)
	}
	aws2 := "ASIA" + "R8V4C6B2N9M1L5K3"
	pair := ScrubText(awsTok + "," + aws2)
	if strings.Contains(pair, awsTok) || strings.Contains(pair, aws2) {
		t.Fatalf("back-to-back single-delimiter AWS tokens leaked: %q", pair)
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
	if TruncateUTF8(s, 0) != "" || TruncateUTF8("", 5) != "" {
		t.Fatal("expected empty string for zero limit or empty input")
	}
}

func TestCanonicalSecretFPAndPaths(t *testing.T) {
	hex64 := "ABCDEF0123456789" + strings.Repeat("0", 48)
	if got := CanonicalSecretFP("sha256:" + hex64); got != "abcdef012345" {
		t.Fatalf("expected stripped sha256 prefix 12-hex, got %q", got)
	}
	if got := CanonicalSecretFP("raw-non-hex-token-value"); got != Fingerprint12("raw-non-hex-token-value") {
		t.Fatalf("expected hashed non-hex fallback, got %q", got)
	}
	if got := CanonicalSecretFP("abc"); got != "abc" {
		t.Fatalf("expected short fingerprint unchanged, got %q", got)
	}
	if got := CleanTargetPath(`//wsl.localhost/kali-linux/var/log/auth.log`); got != "/var/log/auth.log" {
		t.Fatalf("unexpected CleanTargetPath result: %q", got)
	}
	if got := StripBasePrefix(`/tmp/case/sub/file.json`, `/tmp/case`); got != "sub/file.json" {
		t.Fatalf("unexpected StripBasePrefix result: %q", got)
	}
	if got := StripBasePrefix(`/tmp/case`, `/tmp/case`); got != "case" {
		t.Fatalf("unexpected exact-match StripBasePrefix result: %q", got)
	}
	if got := StripBasePrefix(`/other/file.json`, `/tmp/case`); got != "/other/file.json" {
		t.Fatalf("unexpected outside-base StripBasePrefix result: %q", got)
	}
}
