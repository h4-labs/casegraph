package timeline

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestBuildClustersAndBlindSpots(t *testing.T) {
	sha := strings.Repeat("a", 64)
	snap := store.Snapshot{
		Facts: []store.Fact{
			{ID: 1, SkillID: "hayabusa", RuleID: "HAYABUSA-1", Severity: "HIGH", Title: "Important Log File Cleared", ObservedAt: "2019-03-19 23:34:25.894 +00:00", SourcePath: "sys.evtx", EvidenceSHA256: sha, AnchorRef: "r1"},
			{ID: 2, SkillID: "hayabusa", RuleID: "HAYABUSA-2", Severity: "HIGH", Title: "Log Cleared", ObservedAt: "2019-03-19 23:35:07.524 +00:00", SourcePath: "sec.evtx", EvidenceSHA256: sha, AnchorRef: "r2"},
			{ID: 3, SkillID: "cloudtrail-json", RuleID: "CLOUDTRAIL-STOPLOGGING", Severity: "CRITICAL", Title: "StopLogging", ObservedAt: "2026-12-23T10:00:00Z", SourcePath: "ct.json", EvidenceSHA256: sha, AnchorRef: "ct1"},
			{ID: 5, SkillID: "k8s-audit-jsonl", RuleID: "K8S-AUDIT-WEBHOOK-TAMPER", Severity: "CRITICAL", Title: "webhook tamper", ObservedAt: "2026-12-23T10:05:00Z", SourcePath: "audit.jsonl", EvidenceSHA256: sha, AnchorRef: "k1"},
			{ID: 4, SkillID: "zizmor", RuleID: "ZIZMOR-UNPINNED-USES", Severity: "LOW", Title: "unpinned", ObservedAt: "", SourcePath: "ci.yml", EvidenceSHA256: sha, AnchorRef: "l1"},
		},
	}
	rep := Build(snap)
	if rep.ObservedCount != 4 || rep.UndatedCount != 1 {
		t.Fatalf("expected 4 observed + 1 undated, got %d/%d", rep.ObservedCount, rep.UndatedCount)
	}
	if len(rep.Clusters) != 2 {
		t.Fatalf("expected 2 separate clusters (2019 vs 2026), got %d: %+v", len(rep.Clusters), rep.Clusters)
	}
	if rep.Clusters[0].DwellSeconds != 41 {
		t.Fatalf("expected cluster 1 dwell=41s, got %ds", rep.Clusters[0].DwellSeconds)
	}
	if len(rep.BlindSpots) < 3 {
		t.Fatalf("expected log-clear + cloud-tamper + k8s-tamper blind spots, got %+v", rep.BlindSpots)
	}
}

func TestParseTimestampVariants(t *testing.T) {
	cases := []string{
		"2026-12-23T10:00:00Z",
		"2026-12-23T10:00:00.000000+0000",
		"2019-03-19 23:34:25.894 +00:00",
		"1766491200.5",
		"1766491200500",
	}
	for _, tc := range cases {
		if _, ok := ParseTimestamp(tc); !ok {
			t.Fatalf("failed to parse timestamp %q", tc)
		}
	}
	if _, ok := ParseTimestamp("not-a-timestamp"); ok {
		t.Fatal("expected invalid timestamp rejection")
	}
}
