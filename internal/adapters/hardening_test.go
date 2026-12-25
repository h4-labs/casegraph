package adapters

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveEvidenceHashBlocksTraversalAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()
	insideFile := filepath.Join(root, "inside.txt")
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(insideFile, []byte("inside evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte("outside host file"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "escape.txt")
	_ = os.Symlink(outsideFile, linkPath)

	fallback := strings.Repeat("f", 64)
	pc := ParseContext{
		TargetPath:   root,
		OutputSHA256: fallback,
		KnownHashes:  map[string]string{},
	}

	// Inside regular file resolves to its real SHA-256 (not fallback).
	if got := pc.resolveEvidenceHash("inside.txt", []byte("out")); got == fallback || len(got) != 64 {
		t.Fatalf("expected real hash for inside.txt, got %q", got)
	}

	// Outside absolute path, ../ traversal, and symlink must NOT be hashed.
	for _, untrusted := range []string{outsideFile, filepath.Join("..", filepath.Base(outsideDir), "secret.txt"), "escape.txt"} {
		if got := pc.resolveEvidenceHash(untrusted, []byte("out")); got != fallback {
			t.Fatalf("untrusted path %q unexpectedly hashed local file: got %q want fallback %q", untrusted, got, fallback)
		}
	}

	// Empty TargetPath must never touch the filesystem.
	pcEmpty := ParseContext{OutputSHA256: fallback}
	if got := pcEmpty.resolveEvidenceHash(outsideFile, []byte("out")); got != fallback {
		t.Fatalf("empty TargetPath hashed arbitrary path %q: got %q", outsideFile, got)
	}
}

func TestSecretScanPrefixNormalizationAndDescriptionScrub(t *testing.T) {
	rawTok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	fullHash := strings.Repeat("ab", 32)
	payload := []byte(`{"schema_version":"1","findings":[{"rule_id":"github-pat","description":"Saw ` + rawTok + ` in env","severity":"HIGH","match":{"value":"REDACTED","fingerprint":"SHA256:` + strings.ToUpper(fullHash) + `"},"location":{"path":"a.env","start_line":2}}]}`)
	d, err := ParseSecretScan(payload, ParseContext{TargetPath: "/repo"})
	if err != nil || len(d.Facts) != 1 {
		t.Fatalf("ParseSecretScan failed: %+v err=%v", d, err)
	}
	if strings.Contains(d.Facts[0].Title, rawTok) {
		t.Fatalf("raw token leaked in secretscan title: %q", d.Facts[0].Title)
	}
	wantFP := fullHash[:12]
	if !strings.Contains(d.Facts[0].Title, "fp:"+wantFP) {
		t.Fatalf("expected sha256:-prefixed uppercase hex fingerprint normalized to %s, got %q", wantFP, d.Facts[0].Title)
	}
}

func TestVelociraptorParsesAddrPortEndpoints(t *testing.T) {
	raw := []byte(`{"_Source":"Windows.Network.Netstat","Fqdn":"ws01.local","Exe":"C:\\temp\\agent.exe","RemoteAddr":"198.51.100.7:443"}` + "\n" +
		`{"_Source":"Linux.Network.Netstat","Fqdn":"srv02.local","Exe":"/tmp/beacon","RemoteAddr":"[2001:db8::9]:8443"}` + "\n")
	d, err := ParseVelociraptorJSONL(raw, ParseContext{TargetPath: "netstat.jsonl"})
	if err != nil {
		t.Fatalf("ParseVelociraptorJSONL: %v", err)
	}
	ips := map[string]bool{}
	for _, n := range d.Nodes {
		if n.Kind == "ip" {
			ips[n.Key] = true
		}
	}
	if !ips["198.51.100.7"] || !ips["2001:db8::9"] {
		t.Fatalf("expected parsed IPv4 and IPv6 endpoints from addr:port, got %v", ips)
	}
}

func TestSuricataFileinfoScrubsAndHandlesWindowsPath(t *testing.T) {
	tok := "ghp_" + "9X8Y7Z6W5V4U3T2S1R0Q9P8O7N6M5L4K3J2I"
	sha := strings.Repeat("c", 64)
	raw := []byte(`{"timestamp":"2026-12-24T12:00:00+0000","event_type":"fileinfo","src_ip":"10.0.0.5","dest_ip":"203.0.113.10","fileinfo":{"filename":"C:\\Users\\bob\\drop_` + tok + `.txt","sha256":"` + sha + `","size":42}}` + "\n")
	d, err := ParseSuricataEVE(raw, ParseContext{TargetPath: "eve.json"})
	if err != nil || len(d.Facts) != 1 {
		t.Fatalf("ParseSuricataEVE failed: %+v err=%v", d, err)
	}
	if strings.Contains(d.Facts[0].Title, tok) || strings.Contains(d.Facts[0].Title, `C:\Users`) {
		t.Fatalf("suricata fileinfo title leaked token or full Windows path: %q", d.Facts[0].Title)
	}
	if d.Facts[0].ObservedAt != "2026-12-24T12:00:00+00:00" {
		t.Fatalf("expected normalized RFC3339 offset, got %q", d.Facts[0].ObservedAt)
	}
}
