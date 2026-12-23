package adapters

import (
	"strings"
	"testing"
)

func TestV070AdaptersAndSecretScrubbing(t *testing.T) {
	// 1. AWS CloudTrail
	ctRaw := []byte(`{"Records":[{"eventID":"ev-1","eventTime":"2026-12-23T10:00:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.10","recipientAccountId":"111122223333","userIdentity":{"arn":"arn:aws:iam::111122223333:user/alice"}}]}`)
	ct, err := ParseCloudTrailJSON(ctRaw, ParseContext{TargetPath: "ct.json"})
	if err != nil || len(ct.Facts) != 1 || ct.Facts[0].Severity != "CRITICAL" || ct.Facts[0].RuleID != "CLOUDTRAIL-STOPLOGGING" {
		t.Fatalf("unexpected CloudTrail delta: err=%v %+v", err, ct.Facts)
	}

	// 2. Nuclei JSONL (must scrub secrets in matched-at)
	fakeTok := "ghp_" + strings.Repeat("Z", 36)
	nucRaw := []byte(`{"template-id":"exposed-env","host":"https://api.example:8443","matched-at":"https://api.example/.env?tok=` + fakeTok + `","ip":"203.0.113.20","timestamp":"2026-12-23T10:02:00Z","info":{"name":"Exposed Env","severity":"high","tags":["exposure"]}}` + "\n")
	nuc, err := ParseNucleiJSONL(nucRaw, ParseContext{TargetPath: "nuc.jsonl"})
	if err != nil || len(nuc.Facts) != 1 || strings.Contains(nuc.Facts[0].Detail, fakeTok) {
		t.Fatalf("unexpected Nuclei delta or unscrubbed secret: err=%v %+v", err, nuc.Facts)
	}

	// 3. Google OSV-Scanner JSON
	osvRaw := []byte(`{"results":[{"source":{"path":"package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"hono","version":"4.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-xxxx","aliases":["CVE-2026-4242"],"summary":"route bypass","database_specific":{"severity":"HIGH"}}]}]}]}`)
	osv, err := ParseOSVJSON(osvRaw, ParseContext{TargetPath: "osv.json"})
	if err != nil || len(osv.Facts) != 1 || osv.Facts[0].RuleID != "OSV-CVE-2026-4242" {
		t.Fatalf("unexpected OSV delta: err=%v %+v", err, osv.Facts)
	}

	// 4. Velociraptor JSONL (scrub secret in cmdline)
	vRaw := []byte(`{"_Source":"Windows.Sys.Pslist","Fqdn":"WIN-01","Username":"CORP\\bob","Exe":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell -enc ABC tok=` + fakeTok + `","SHA256":"` + strings.Repeat("b", 64) + `","RemoteAddr":"198.51.100.10","Timestamp":"2026-12-23T10:05:00Z"}` + "\n")
	vr, err := ParseVelociraptorJSONL(vRaw, ParseContext{TargetPath: "velo.jsonl"})
	if err != nil || len(vr.Facts) != 1 || vr.Facts[0].Severity != "HIGH" || strings.Contains(vr.Facts[0].Detail, fakeTok) {
		t.Fatalf("unexpected Velociraptor delta or unscrubbed secret: err=%v %+v", err, vr.Facts)
	}
}
