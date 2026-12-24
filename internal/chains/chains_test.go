package chains

import (
	"strings"
	"testing"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestAnalyzeChainsAndChokePoints(t *testing.T) {
	sha := strings.Repeat("a", 64)
	snap := store.Snapshot{
		Nodes: []store.Node{
			{ID: 1, Kind: "cve", Key: "CVE-2026-4242", Label: "CVE-2026-4242"},
			{ID: 2, Kind: "package", Key: "pkg:npm/hono@4.0.0", Label: "hono@4.0.0"},
			{ID: 3, Kind: "file", Key: "package-lock.json", Label: "package-lock.json"},
			{ID: 4, Kind: "secret_fp", Key: "deadbeef1234", Label: "deadbeef1234"},
			{ID: 5, Kind: "domain", Key: "beacon.example", Label: "beacon.example"},
		},
		Edges: []store.Edge{
			{ID: 1, SrcNodeID: 2, Rel: "affected_by", DstNodeID: 1},
			{ID: 2, SrcNodeID: 3, Rel: "contains_pkg", DstNodeID: 2},
			{ID: 3, SrcNodeID: 3, Rel: "exposes_secret", DstNodeID: 4},
		},
		Facts: []store.Fact{
			{ID: 1, SkillID: "trivy-json", RuleID: "TRIVY-CVE-2026-4242", Severity: "CRITICAL", Title: "Route bypass", SourcePath: "package-lock.json", EvidenceSHA256: sha, AnchorRef: "a", LinkedNodeIDs: []int64{1, 2, 3}},
			{ID: 2, SkillID: "betterleaks", RuleID: "SECRET-GITHUB-PAT", Severity: "HIGH", Title: "Token", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "b", LinkedNodeIDs: []int64{4}},
			{ID: 3, SkillID: "trivy-json", RuleID: "TRIVY-SECRET-GITHUB-PAT", Severity: "HIGH", Title: "Token", SourcePath: "package-lock.json", EvidenceSHA256: sha, AnchorRef: "c", LinkedNodeIDs: []int64{3, 4}},
			{ID: 4, SkillID: "cyclonedx-json", RuleID: "SBOM-COMP", Severity: "INFO", Title: "hono", SourcePath: "sbom.json", EvidenceSHA256: sha, AnchorRef: "d", LinkedNodeIDs: []int64{2}},
			{ID: 5, SkillID: "suricata-eve", RuleID: "SURICATA-ALERT-2049", Severity: "HIGH", Title: "Beacon", SourcePath: "eve.json", EvidenceSHA256: sha, AnchorRef: "e", LinkedNodeIDs: []int64{5}},
		},
	}

	rep := Analyze(snap)
	if rep.ChainCount != 2 {
		t.Fatalf("expected 2 chains (supply-chain + beacon), got %d: %+v", rep.ChainCount, rep.Chains)
	}
	if rep.CorrelatedChains != 1 || rep.MaxChainSeverity != "CRITICAL" {
		t.Fatalf("unexpected chain stats: %+v", rep)
	}
	if rep.CompressionPercent < 50 {
		t.Fatalf("expected >=50%% compression from 5 facts -> 2 chains, got %d%%", rep.CompressionPercent)
	}
	if len(rep.ChokePoints) == 0 {
		t.Fatal("expected choke points to be ranked")
	}
	// secret_fp or package-lock.json touches 2 high/crit facts across tools.
	top := rep.ChokePoints[0]
	if top.Disconnected < 2 {
		t.Fatalf("expected top choke point to disconnect >=2 high/crit facts, got %+v", top)
	}

	// Regression: broad co-occurrence CORR-003 must NOT glue unrelated CI workflows to npm CVEs.
	snap2 := store.Snapshot{
		Nodes: []store.Node{
			{ID: 1, Kind: "cve", Key: "CVE-2026-4242", Label: "CVE-2026-4242"},
			{ID: 2, Kind: "workflow", Key: "ci.yml", Label: "ci.yml"},
			{ID: 3, Kind: "secret_fp", Key: "deadbeef1234", Label: "deadbeef1234"},
		},
		Facts: []store.Fact{
			{ID: 1, SkillID: "trivy-json", RuleID: "TRIVY-CVE-2026-4242", Severity: "CRITICAL", Title: "CVE", SourcePath: "lock", EvidenceSHA256: sha, AnchorRef: "a", LinkedNodeIDs: []int64{1}},
			{ID: 2, SkillID: "zizmor", RuleID: "ZIZMOR-TEMPLATE-INJECTION", Severity: "HIGH", Title: "CI", SourcePath: "ci.yml", EvidenceSHA256: sha, AnchorRef: "b", LinkedNodeIDs: []int64{2}},
			{ID: 3, SkillID: "correlate", RuleID: "CORR-003", Severity: "HIGH", Title: "co-occ", SourcePath: "ci.yml", EvidenceSHA256: sha, AnchorRef: "c", LinkedNodeIDs: []int64{2, 3}},
			{ID: 4, SkillID: "betterleaks", RuleID: "SECRET-PAT", Severity: "HIGH", Title: "tok", SourcePath: "app.js", EvidenceSHA256: sha, AnchorRef: "d", LinkedNodeIDs: []int64{3}},
		},
	}
	rep2 := Analyze(snap2)
	if rep2.ChainCount != 3 {
		t.Fatalf("expected 3 separate chains (CORR-003 must not fuse domains), got %d: %+v", rep2.ChainCount, rep2.Chains)
	}
}

func TestTemporalWindowAndGenericBridgeSplitting(t *testing.T) {
	sha := strings.Repeat("b", 64)
	snap := store.Snapshot{
		Nodes: []store.Node{
			{ID: 1, Kind: "host", Key: "MSEDGEWIN10", Label: "MSEDGEWIN10"},
			{ID: 2, Kind: "process", Key: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Label: "powershell.exe"},
			{ID: 3, Kind: "secret_fp", Key: "1abd370979ca", Label: "1abd370979ca"},
		},
		Facts: []store.Fact{
			// Two events on the same host 2 years apart must split under 6h/24h windows.
			{ID: 1, SkillID: "hayabusa", RuleID: "H-1", Severity: "HIGH", Title: "2019 alert", SourcePath: "a.evtx", EvidenceSHA256: sha, AnchorRef: "1", ObservedAt: "2019-05-18T17:16:16Z", LinkedNodeIDs: []int64{1}},
			{ID: 2, SkillID: "hayabusa", RuleID: "H-2", Severity: "HIGH", Title: "2021 alert", SourcePath: "b.evtx", EvidenceSHA256: sha, AnchorRef: "2", ObservedAt: "2021-10-21T16:27:12Z", LinkedNodeIDs: []int64{1}},
			// Generic powershell.exe at the same timestamp must NOT bridge unrelated facts.
			{ID: 3, SkillID: "hayabusa", RuleID: "H-3", Severity: "MEDIUM", Title: "ps A", SourcePath: "c.evtx", EvidenceSHA256: sha, AnchorRef: "3", ObservedAt: "2026-12-23T10:00:00Z", LinkedNodeIDs: []int64{2}},
			{ID: 4, SkillID: "hayabusa", RuleID: "H-4", Severity: "MEDIUM", Title: "ps B", SourcePath: "d.evtx", EvidenceSHA256: sha, AnchorRef: "4", ObservedAt: "2026-12-23T10:01:00Z", LinkedNodeIDs: []int64{2}},
			// Undated agentir secret_fp + dated agenttap secret_fp MUST still correlate.
			{ID: 5, SkillID: "agentir-leakcheck", RuleID: "AGENTIR-GITHUB_PAT", Severity: "CRITICAL", Title: "deleted key", SourcePath: ".claude/history.jsonl", EvidenceSHA256: sha, AnchorRef: "5", LinkedNodeIDs: []int64{3}},
			{ID: 6, SkillID: "agenttap", RuleID: "SCAN-SEC-001", Severity: "CRITICAL", Title: "wire leak", SourcePath: "ocsf.jsonl", EvidenceSHA256: sha, AnchorRef: "6", ObservedAt: "2026-12-23T11:00:00Z", LinkedNodeIDs: []int64{3}},
		},
	}

	scoped := AnalyzeWithOptions(snap, Options{Window: 6 * time.Hour})
	if scoped.ChainCount != 5 {
		t.Fatalf("expected 5 chains (2019 split from 2021, ps A/B split, secret_fp joined), got %d: %+v", scoped.ChainCount, scoped.Chains)
	}
	// Disabling window and allowing generic bridges collapses back to 3 chains.
	unbounded := AnalyzeWithOptions(snap, Options{Window: 0, AllowGenericBridges: true})
	if unbounded.ChainCount != 3 {
		t.Fatalf("expected 3 chains when unbounded+allowGenericBridges, got %d", unbounded.ChainCount)
	}
}

func TestHighDegreeHubEdgeTwoPointerJoin(t *testing.T) {
	sha := strings.Repeat("c", 64)
	nodes := []store.Node{
		{ID: 1, Kind: "host", Key: "HUB-01", Label: "HUB-01"},
		{ID: 2, Kind: "domain", Key: "c2.example", Label: "c2.example"},
	}
	edges := []store.Edge{{ID: 1, SrcNodeID: 1, Rel: "contacted", DstNodeID: 2}}
	var facts []store.Fact
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// 75 earlier events on HUB-01 separated by 2 days each (must NOT drop fact #76!).
	for i := 0; i < 75; i++ {
		facts = append(facts, store.Fact{
			ID: int64(i + 1), SkillID: "hayabusa", RuleID: "H", Severity: "LOW",
			Title: "old", SourcePath: "old.evtx", EvidenceSHA256: sha,
			AnchorRef:     "a",
			ObservedAt:    base.Add(time.Duration(i*48) * time.Hour).Format(time.RFC3339),
			LinkedNodeIDs: []int64{1},
		})
	}
	hitTS := base.Add(200 * 24 * time.Hour)
	facts = append(facts,
		store.Fact{ID: 76, SkillID: "hayabusa", RuleID: "H-HIT", Severity: "HIGH", Title: "hub hit", SourcePath: "h.evtx", EvidenceSHA256: sha, AnchorRef: "b", ObservedAt: hitTS.Format(time.RFC3339), LinkedNodeIDs: []int64{1}},
		store.Fact{ID: 77, SkillID: "suricata-eve", RuleID: "S-HIT", Severity: "HIGH", Title: "net hit", SourcePath: "eve.json", EvidenceSHA256: sha, AnchorRef: "c", ObservedAt: hitTS.Add(5 * time.Minute).Format(time.RFC3339), LinkedNodeIDs: []int64{2}},
	)
	rep := AnalyzeWithOptions(store.Snapshot{Nodes: nodes, Edges: edges, Facts: facts}, Options{Window: 6 * time.Hour})
	// 75 isolated old chains + 1 joined chain (facts 76+77) = 76 chains total.
	if rep.ChainCount != 76 {
		t.Fatalf("expected 76 chains (fact #76+#77 joined across >64 hub node), got %d", rep.ChainCount)
	}
}
