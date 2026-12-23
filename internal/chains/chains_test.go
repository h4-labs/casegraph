package chains

import (
	"strings"
	"testing"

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
