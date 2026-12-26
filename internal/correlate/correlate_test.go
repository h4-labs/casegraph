package correlate

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/correlations"
	"github.com/h4-labs/casegraph/internal/store"
)

func TestEmbeddedRulesAndEvaluators(t *testing.T) {
	rules, err := LoadWithOverlay(correlations.FS, ".", "")
	if err != nil {
		t.Fatalf("LoadWithOverlay: %v", err)
	}
	if len(rules) < 14 {
		t.Fatalf("expected >= 14 embedded correlation rules, got %d", len(rules))
	}

	sha := strings.Repeat("a", 64)
	fileHash := strings.Repeat("b", 64)
	snap := store.Snapshot{
		Nodes: []store.Node{
			{ID: 1, Kind: "secret_fp", Key: "deadbeef01020304", Label: "fp"},
			{ID: 2, Kind: "domain", Key: "beacon.example", Label: "beacon.example"},
			{ID: 3, Kind: "electron_app", Key: "/apps/demo", Label: "demo"},
			{ID: 4, Kind: "file", Key: "app.js", Label: "app.js"},
			{ID: 5, Kind: "hash", Key: fileHash, Label: fileHash[:12]},
			{ID: 6, Kind: "package", Key: "pkg:npm/hono@4.0.0", Label: "hono@4.0.0"},
			{ID: 7, Kind: "ip", Key: "203.0.113.42", Label: "203.0.113.42"},
		},
		Facts: []store.Fact{
			{ID: 1, SkillID: "agentir-leakcheck", RuleID: "AGENTIR-GITHUB_PAT", Severity: "CRITICAL", Title: "key", Detail: "deleted_or_sidecar=true", SourcePath: "store.db", EvidenceSHA256: sha, AnchorRef: "layer:DELETED_WAL_HISTORY", LinkedNodeIDs: []int64{1}},
			{ID: 2, SkillID: "betterleaks", RuleID: "SECRET-GITHUB-PAT", Severity: "HIGH", Title: "key", Detail: "line 1", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "line:1", LinkedNodeIDs: []int64{1, 4}},
			{ID: 3, SkillID: "zizmor", RuleID: "ZIZMOR-TEMPLATE-INJECTION", Severity: "HIGH", Title: "inj", Detail: "expr", SourcePath: "ci.yml", EvidenceSHA256: sha, AnchorRef: "line:5-5"},
			{ID: 4, SkillID: "asar-census", RuleID: "FUSE-001", Severity: "HIGH", Title: "RunAsNode", Detail: "enabled", SourcePath: "demo.bin", EvidenceSHA256: sha, AnchorRef: "offset:0x4", LinkedNodeIDs: []int64{3}},
			{ID: 5, SkillID: "hayabusa", RuleID: "HAYABUSA-1", Severity: "HIGH", Title: "ELECTRON_RUN_AS_NODE dns", Detail: "queried beacon.example", SourcePath: "sec.evtx", EvidenceSHA256: sha, AnchorRef: "record:42", LinkedNodeIDs: []int64{5}},
			{ID: 6, SkillID: "mcp-diff", RuleID: "MCP-DIFF-001", Severity: "HIGH", Title: "drift", Detail: "endpoint changed", SourcePath: "diff.json", EvidenceSHA256: sha, AnchorRef: "diff:1"},
			{ID: 7, SkillID: "sarif", RuleID: "SARIF-OPENGREP-SQLI", Severity: "HIGH", Title: "sqli", Detail: "query", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "line:12", LinkedNodeIDs: []int64{4}},
			{ID: 8, SkillID: "suricata-eve", RuleID: "SURICATA-FILEINFO", Severity: "INFO", Title: "file", Detail: "sha", SourcePath: "eve.json", EvidenceSHA256: sha, AnchorRef: "eve:file:1", LinkedNodeIDs: []int64{5}},
			{ID: 9, SkillID: "suricata-eve", RuleID: "SURICATA-ALERT-2049", Severity: "HIGH", Title: "ET Beacon", Detail: "c2", SourcePath: "eve.json", EvidenceSHA256: sha, AnchorRef: "eve:alert:1", LinkedNodeIDs: []int64{2, 7}},
			{ID: 10, SkillID: "zeek-jsonl", RuleID: "ZEEK-DNS", Severity: "INFO", Title: "dns", Detail: "beacon.example", SourcePath: "dns.log", EvidenceSHA256: sha, AnchorRef: "zeek:dns:1", LinkedNodeIDs: []int64{2, 7}},
			{ID: 11, SkillID: "trivy-json", RuleID: "TRIVY-CVE-2026-4242", Severity: "CRITICAL", Title: "bypass", Detail: "pkg", SourcePath: "lock", EvidenceSHA256: sha, AnchorRef: "trivy:1", LinkedNodeIDs: []int64{6}},
			{ID: 12, SkillID: "cyclonedx-json", RuleID: "SBOM-COMP", Severity: "INFO", Title: "hono", Detail: "comp", SourcePath: "sbom.json", EvidenceSHA256: sha, AnchorRef: "sbom:1", LinkedNodeIDs: []int64{6}},
			{ID: 13, SkillID: "cloudtrail-json", RuleID: "CLOUDTRAIL-STOPLOGGING", Severity: "CRITICAL", Title: "stop", Detail: "ct", SourcePath: "ct.json", EvidenceSHA256: sha, AnchorRef: "ct:1", LinkedNodeIDs: []int64{7}},
			{ID: 14, SkillID: "nuclei-jsonl", RuleID: "NUCLEI-EXPOSED-ENV", Severity: "HIGH", Title: "env", Detail: "nuc", SourcePath: "nuc.jsonl", EvidenceSHA256: sha, AnchorRef: "nuc:1", LinkedNodeIDs: []int64{2}},
			{ID: 15, SkillID: "osv-json", RuleID: "OSV-CVE-2026-4242", Severity: "HIGH", Title: "vuln", Detail: "osv", SourcePath: "osv.json", EvidenceSHA256: sha, AnchorRef: "osv:1", LinkedNodeIDs: []int64{6}},
		},
	}

	delta := Evaluate(snap, rules, nil)
	got := map[string]bool{}
	for _, f := range delta.Facts {
		got[f.RuleID] = true
		if len(f.EvidenceSHA256) != 64 || f.SourcePath == "" || f.AnchorRef == "" {
			t.Fatalf("correlation fact missing anchor invariant: %+v", f)
		}
	}
	for _, id := range []string{"CORR-001", "CORR-002", "CORR-003", "CORR-004", "CORR-005", "CORR-006", "CORR-007", "CORR-008", "CORR-009", "CORR-010", "CORR-011", "CORR-012", "CORR-013", "CORR-014"} {
		if !got[id] {
			t.Fatalf("expected %s to fire, got %v", id, got)
		}
	}

	// Regression: INFO-only SURICATA-DNS + ZEEK-DNS must NOT trigger CORR-010/CORR-011.
	infoSnap := store.Snapshot{
		Nodes: []store.Node{{ID: 2, Kind: "domain", Key: "cdn.example", Label: "cdn.example"}, {ID: 7, Kind: "ip", Key: "1.1.1.1", Label: "1.1.1.1"}},
		Facts: []store.Fact{
			{ID: 20, SkillID: "suricata-eve", RuleID: "SURICATA-DNS", Severity: "INFO", Title: "dns", SourcePath: "eve.json", EvidenceSHA256: sha, AnchorRef: "eve:dns:1", LinkedNodeIDs: []int64{2, 7}},
			{ID: 21, SkillID: "zeek-jsonl", RuleID: "ZEEK-DNS", Severity: "INFO", Title: "dns", SourcePath: "dns.log", EvidenceSHA256: sha, AnchorRef: "zeek:dns:1", LinkedNodeIDs: []int64{2, 7}},
		},
	}
	for _, f := range Evaluate(infoSnap, rules, nil).Facts {
		if f.RuleID == "CORR-010" || f.RuleID == "CORR-011" {
			t.Fatalf("%s must not fire on INFO-only SURICATA-DNS: %+v", f.RuleID, f)
		}
	}

	// Regression: LIVE_TEXT agentir fact with deleted_or_sidecar=false must NOT trigger CORR-002.
	liveSnap := store.Snapshot{
		Facts: []store.Fact{{
			ID: 10, SkillID: "agentir-leakcheck", RuleID: "AGENTIR-GITHUB_PAT", Severity: "CRITICAL",
			Title: "Exposed github_pat in LIVE_TEXT", Detail: "agent=claude_code deleted_or_sidecar=false",
			SourcePath: "history.jsonl", EvidenceSHA256: sha, AnchorRef: "layer:LIVE_TEXT:fp:123456789abc",
		}},
	}
	liveDelta := Evaluate(liveSnap, rules, nil)
	for _, f := range liveDelta.Facts {
		if f.RuleID == "CORR-002" {
			t.Fatalf("CORR-002 must not fire on LIVE_TEXT with deleted_or_sidecar=false: %+v", f)
		}
	}
}

// TestCorrelationAnchorDeterminism ensures shifting SQLite primary keys (e.g. when a new
// unrelated file is added in a PR) never alters CORR-* AnchorRefs under --baseline diffing.
func TestCorrelationAnchorDeterminism(t *testing.T) {
	rules, err := LoadWithOverlay(correlations.FS, ".", "")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("c", 64)
	buildSnap := func(offset int64) store.Snapshot {
		return store.Snapshot{
			Nodes: []store.Node{
				{ID: 1 + offset, Kind: "file", Key: "app.js", Label: "app.js"},
				{ID: 2 + offset, Kind: "secret_fp", Key: "deadbeef0102", Label: "deadbeef0102"},
				{ID: 3 + offset, Kind: "package", Key: "pkg:npm/hono@4.0.0", Label: "hono@4.0.0"},
			},
			Facts: []store.Fact{
				{ID: 10 + offset, SkillID: "secretscan", RuleID: "SECRET-TEST", Severity: "HIGH", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "line:1", LinkedNodeIDs: []int64{1 + offset, 2 + offset}},
				{ID: 11 + offset, SkillID: "sarif", RuleID: "SARIF-SQLI", Severity: "HIGH", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "line:9", LinkedNodeIDs: []int64{1 + offset}},
				{ID: 12 + offset, SkillID: "trivy-json", RuleID: "TRIVY-CVE-1", Severity: "CRITICAL", SourcePath: "lock", EvidenceSHA256: sha, AnchorRef: "trivy:1", LinkedNodeIDs: []int64{3 + offset}},
				{ID: 13 + offset, SkillID: "cyclonedx-json", RuleID: "SBOM-COMP", Severity: "INFO", SourcePath: "sbom.json", EvidenceSHA256: sha, AnchorRef: "sbom:1", LinkedNodeIDs: []int64{3 + offset}},
			},
		}
	}
	d1 := Evaluate(buildSnap(0), rules, nil)
	d2 := Evaluate(buildSnap(500), rules, nil)
	if len(d1.Facts) == 0 || len(d1.Facts) != len(d2.Facts) {
		t.Fatalf("fact count drift: %d vs %d", len(d1.Facts), len(d2.Facts))
	}
	for i := range d1.Facts {
		if d1.Facts[i].AnchorRef != d2.Facts[i].AnchorRef || d1.Facts[i].Detail != d2.Facts[i].Detail {
			t.Fatalf("row-ID shift changed correlation fact %d:\n  %s | %s\n  %s | %s",
				i, d1.Facts[i].AnchorRef, d1.Facts[i].Detail, d2.Facts[i].AnchorRef, d2.Facts[i].Detail)
		}
	}
}

func TestContainsNetworkNeedleBoundaries(t *testing.T) {
	cases := []struct {
		hay, needle, kind string
		want              bool
	}{
		{"outbound to https://beacon.example/c2", "beacon.example", "domain", true},
		{"sub.beacon.example queried", "beacon.example", "domain", true},
		{"connected to evilbeacon.example", "beacon.example", "domain", false},
		{"redirect beacon.example.attacker.test", "beacon.example", "domain", false},
		{"beacon.example2 host", "beacon.example", "domain", false},
		{"egress 1.2.3.4:443 tcp", "1.2.3.4", "ip", true},
		{"version 11.2.3.40 build", "1.2.3.4", "ip", false},
		{"addr 1.2.3.45 seen", "1.2.3.4", "ip", false},
		{"peer [2001:db8::1]:8443 ok", "2001:db8::1", "ip", true},
		{"peer 2001:db8::10 ok", "2001:db8::1", "ip", false},
	}
	for _, tc := range cases {
		if got := containsNetworkNeedle(tc.hay, tc.needle, tc.kind); got != tc.want {
			t.Fatalf("containsNetworkNeedle(%q, %q, %q) = %v, want %v", tc.hay, tc.needle, tc.kind, got, tc.want)
		}
	}
}

func TestElectronCORR015AndCORR017Granularity(t *testing.T) {
	rules, err := LoadWithOverlay(correlations.FS, ".", "")
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("d", 64)
	// FUSE-001 + BT-IPC-003 => CORR-015 CRITICAL (and NOT CORR-017)
	ipcSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 1, RuleID: "FUSE-001", Severity: "HIGH", SourcePath: "app", EvidenceSHA256: sha, AnchorRef: "f1"},
			{ID: 2, RuleID: "BT-IPC-003", Severity: "HIGH", SourcePath: "plugins.js", EvidenceSHA256: sha, AnchorRef: "b1"},
		},
	}
	gotIPC := map[string]bool{}
	for _, f := range Evaluate(ipcSnap, rules, nil).Facts {
		gotIPC[f.RuleID] = true
	}
	if !gotIPC["CORR-015"] || gotIPC["CORR-017"] {
		t.Fatalf("expected CORR-015 only for FUSE-001 + BT-IPC-003, got %v", gotIPC)
	}
	// FUSE-005 + BT-ELECTRON-001 => CORR-017 HIGH (and NOT CORR-015)
	cookieSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 3, RuleID: "FUSE-005", Severity: "MEDIUM", SourcePath: "app", EvidenceSHA256: sha, AnchorRef: "f5"},
			{ID: 4, RuleID: "BT-ELECTRON-001", Severity: "CRITICAL", SourcePath: "main.js", EvidenceSHA256: sha, AnchorRef: "e1"},
		},
	}
	gotCookie := map[string]bool{}
	for _, f := range Evaluate(cookieSnap, rules, nil).Facts {
		gotCookie[f.RuleID] = true
	}
	if !gotCookie["CORR-017"] || gotCookie["CORR-015"] {
		t.Fatalf("expected CORR-017 only for FUSE-005 + BT-ELECTRON-001, got %v", gotCookie)
	}

	// Unified bundletrace BT-FUSE-001 + BT-IPC-003 => CORR-015 CRITICAL (and NOT CORR-017)
	btIPCSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 10, RuleID: "BT-FUSE-001", Severity: "HIGH", SourcePath: "MyApp.exe", EvidenceSHA256: sha, AnchorRef: "offset:0x1000:BT-FUSE-001"},
			{ID: 11, RuleID: "BT-IPC-003", Severity: "HIGH", SourcePath: "plugins.js", EvidenceSHA256: sha, AnchorRef: "b1"},
		},
	}
	gotBTIPC := map[string]bool{}
	for _, f := range Evaluate(btIPCSnap, rules, nil).Facts {
		gotBTIPC[f.RuleID] = true
	}
	if !gotBTIPC["CORR-015"] || gotBTIPC["CORR-017"] {
		t.Fatalf("expected CORR-015 only for BT-FUSE-001 + BT-IPC-003, got %v", gotBTIPC)
	}

	// Unified bundletrace BT-FUSE-005 (OnlyLoadAppFromAsar) + BT-ELECTRON-001 => CORR-015 CRITICAL (and NOT CORR-017)
	btOnlyAsarSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 12, RuleID: "BT-FUSE-005", Severity: "HIGH", SourcePath: "MyApp.exe", EvidenceSHA256: sha, AnchorRef: "offset:0x1000:BT-FUSE-005"},
			{ID: 13, RuleID: "BT-ELECTRON-001", Severity: "CRITICAL", SourcePath: "main.js", EvidenceSHA256: sha, AnchorRef: "e2"},
		},
	}
	gotBTOnlyAsar := map[string]bool{}
	for _, f := range Evaluate(btOnlyAsarSnap, rules, nil).Facts {
		gotBTOnlyAsar[f.RuleID] = true
	}
	if !gotBTOnlyAsar["CORR-015"] || gotBTOnlyAsar["CORR-017"] {
		t.Fatalf("expected CORR-015 only for BT-FUSE-005 + BT-ELECTRON-001, got %v", gotBTOnlyAsar)
	}

	// Unified bundletrace BT-FUSE-006 (EnableCookieEncryption) + BT-ELECTRON-001 => CORR-017 HIGH (and NOT CORR-015)
	btCookieSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 14, RuleID: "BT-FUSE-006", Severity: "MEDIUM", SourcePath: "MyApp.exe", EvidenceSHA256: sha, AnchorRef: "offset:0x1000:BT-FUSE-006"},
			{ID: 15, RuleID: "BT-ELECTRON-001", Severity: "CRITICAL", SourcePath: "main.js", EvidenceSHA256: sha, AnchorRef: "e3"},
		},
	}
	gotBTCookie := map[string]bool{}
	for _, f := range Evaluate(btCookieSnap, rules, nil).Facts {
		gotBTCookie[f.RuleID] = true
	}
	if !gotBTCookie["CORR-017"] || gotBTCookie["CORR-015"] {
		t.Fatalf("expected CORR-017 only for BT-FUSE-006 + BT-ELECTRON-001, got %v", gotBTCookie)
	}

	// Unified bundletrace BT-FUSE-001 + HAYABUSA-1 (ELECTRON_RUN_AS_NODE) => CORR-004 CRITICAL
	btRuntimeSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 16, RuleID: "BT-FUSE-001", Severity: "HIGH", SourcePath: "MyApp.exe", EvidenceSHA256: sha, AnchorRef: "offset:0x1000:BT-FUSE-001"},
			{ID: 17, RuleID: "HAYABUSA-1", Severity: "HIGH", Title: "ELECTRON_RUN_AS_NODE abuse", SourcePath: "sec.evtx", EvidenceSHA256: sha, AnchorRef: "record:1"},
		},
	}
	gotBTRuntime := map[string]bool{}
	for _, f := range Evaluate(btRuntimeSnap, rules, nil).Facts {
		gotBTRuntime[f.RuleID] = true
	}
	if !gotBTRuntime["CORR-004"] {
		t.Fatalf("expected CORR-004 for BT-FUSE-001 + HAYABUSA-1, got %v", gotBTRuntime)
	}

	// CORR-018: K8s audit event + Suricata/CloudTrail sharing an IP
	k8sSnap := store.Snapshot{
		Nodes: []store.Node{{ID: 30, Kind: "ip", Key: "203.0.113.42", Label: "203.0.113.42"}},
		Facts: []store.Fact{
			{ID: 31, SkillID: "k8s-audit-jsonl", RuleID: "K8S-AUDIT-POD-EXEC", Severity: "HIGH", SourcePath: "audit.jsonl", EvidenceSHA256: sha, AnchorRef: "k8saudit:a1:create", LinkedNodeIDs: []int64{30}},
			{ID: 32, SkillID: "suricata-eve", RuleID: "SURICATA-ALERT-2049", Severity: "HIGH", SourcePath: "eve.json", EvidenceSHA256: sha, AnchorRef: "eve:alert:1", LinkedNodeIDs: []int64{30}},
		},
	}
	gotK8s := map[string]bool{}
	for _, f := range Evaluate(k8sSnap, rules, nil).Facts {
		gotK8s[f.RuleID] = true
	}
	if !gotK8s["CORR-018"] {
		t.Fatalf("expected CORR-018 for K8S-AUDIT-POD-EXEC + SURICATA-ALERT, got %v", gotK8s)
	}

	// CORR-019: Grype + SPDX 2.3 SBOM sharing canonical package key
	grypeSnap := store.Snapshot{
		Nodes: []store.Node{{ID: 40, Kind: "package", Key: "pkg:npm/hono@4.0.0", Label: "hono@4.0.0"}},
		Facts: []store.Fact{
			{ID: 41, SkillID: "grype", RuleID: "GRYPE-CVE-2026-5555", Severity: "HIGH", SourcePath: "package-lock.json", EvidenceSHA256: sha, AnchorRef: "grype:CVE-2026-5555:pkg:npm/hono@4.0.0", LinkedNodeIDs: []int64{40}},
			{ID: 42, SkillID: "spdx-json", RuleID: "SBOM-COMP", Severity: "INFO", SourcePath: "sbom.spdx.json", EvidenceSHA256: sha, AnchorRef: "spdx:component:pkg:npm/hono@4.0.0", LinkedNodeIDs: []int64{40}},
		},
	}
	gotGrype := map[string]bool{}
	for _, f := range Evaluate(grypeSnap, rules, nil).Facts {
		gotGrype[f.RuleID] = true
	}
	if !gotGrype["CORR-019"] {
		t.Fatalf("expected CORR-019 for GRYPE + SPDX SBOM-COMP, got %v", gotGrype)
	}

	// CORR-020: workspace AI rules backdoor / Unicode smuggling + runtime MCP wire violation
	aiRulesSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 50, SkillID: "agentir-case", RuleID: "AGENTIR-RULES-BACKDOOR-001", Severity: "CRITICAL", SourcePath: ".cursorrules", EvidenceSHA256: sha, AnchorRef: "agentir-collect:1:AGENTIR-RULES-BACKDOOR-001"},
			{ID: 51, SkillID: "ocsf-jsonl", RuleID: "MCP-RESP-UNI-001", Severity: "CRITICAL", SourcePath: "agenttap.ocsf.jsonl", EvidenceSHA256: sha, AnchorRef: "ocsf:line:1:MCP-RESP-UNI-001"},
		},
	}
	gotAIRules := map[string]bool{}
	for _, f := range Evaluate(aiRulesSnap, rules, nil).Facts {
		gotAIRules[f.RuleID] = true
	}
	if !gotAIRules["CORR-020"] || gotAIRules["CORR-021"] {
		t.Fatalf("expected CORR-020 only, got %v", gotAIRules)
	}

	// CORR-021: MCP SSRF/IMDS config finding + runtime wire SSRF / cloud telemetry
	ssrfSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 60, SkillID: "mcp-diff", RuleID: "MCP-AUDIT-009", Severity: "CRITICAL", SourcePath: ".cursor/mcp.json", EvidenceSHA256: sha, AnchorRef: "mcp-diff:1:MCP-AUDIT-009:bridge"},
			{ID: 61, SkillID: "ocsf-jsonl", RuleID: "MCP-ARG-SSRF-001", Severity: "CRITICAL", SourcePath: "agenttap.ocsf.jsonl", EvidenceSHA256: sha, AnchorRef: "ocsf:line:2:MCP-ARG-SSRF-001"},
		},
	}
	gotSSRF := map[string]bool{}
	for _, f := range Evaluate(ssrfSnap, rules, nil).Facts {
		gotSSRF[f.RuleID] = true
	}
	if !gotSSRF["CORR-021"] || gotSSRF["CORR-020"] {
		t.Fatalf("expected CORR-021 only, got %v", gotSSRF)
	}

	// Upgraded CORR-006 fires on MCP-AUDIT-* + AGENTIR-*
	auditSecretSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 70, SkillID: "mcp-diff", RuleID: "MCP-AUDIT-009", Severity: "CRITICAL", SourcePath: ".mcp.json", EvidenceSHA256: sha, AnchorRef: "mcp-diff:1"},
			{ID: 71, SkillID: "agentir-leakcheck", RuleID: "AGENTIR-GITHUB_PAT", Severity: "HIGH", SourcePath: "history.jsonl", EvidenceSHA256: sha, AnchorRef: "layer:LIVE_TEXT"},
		},
	}
	got006 := map[string]bool{}
	for _, f := range Evaluate(auditSecretSnap, rules, nil).Facts {
		got006[f.RuleID] = true
	}
	if !got006["CORR-006"] {
		t.Fatalf("expected upgraded CORR-006 to fire on MCP-AUDIT-* + AGENTIR-*, got %v", got006)
	}

	// Single-sided inputs must NOT trigger CORR-020 or CORR-021.
	singleSnap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 80, SkillID: "agentir-case", RuleID: "AGENTIR-RULES-BACKDOOR-001", Severity: "CRITICAL", SourcePath: ".cursorrules", EvidenceSHA256: sha, AnchorRef: "a"},
			{ID: 81, SkillID: "mcp-diff", RuleID: "MCP-AUDIT-009", Severity: "CRITICAL", SourcePath: ".mcp.json", EvidenceSHA256: sha, AnchorRef: "b"},
		},
	}
	for _, f := range Evaluate(singleSnap, rules, nil).Facts {
		if f.RuleID == "CORR-020" || f.RuleID == "CORR-021" {
			t.Fatalf("%s must not fire on single-sided input: %+v", f.RuleID, f)
		}
	}
}
