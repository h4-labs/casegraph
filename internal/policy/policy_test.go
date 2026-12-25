package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestPolicyApplyAndExpiryAudit(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	snap := store.Snapshot{
		Nodes: []store.Node{{ID: 1, Kind: "secret_fp", Key: "aaaaaaaaaaaa", Label: "aaaaaaaaaaaa"}},
		Facts: []store.Fact{
			{ID: 1, RuleID: "SECRET-TEST", Severity: "HIGH", SourcePath: "pkg/foo_test.go", LinkedNodeIDs: []int64{1}},
			{ID: 2, RuleID: "ZIZMOR-UNPINNED-USES", Severity: "MEDIUM", SourcePath: ".github/workflows/ci.yml"},
			{ID: 3, RuleID: "TRIVY-CVE-2026-1", Severity: "CRITICAL", SourcePath: "go.sum"},
		},
	}
	pol := Policy{
		Version:      1,
		IgnorePaths:  []Entry{{Value: "*_test.go", Reason: "synthetic test fixtures", Expires: "2027-06-01"}},
		IgnoreRules:  []Entry{{Value: "ZIZMOR-UNPINNED-USES", Reason: "expired waiver", Expires: "2026-01-01"}},
		IgnoreSecret: []Entry{{Value: "bbbbbbbbbbbb", Reason: "unused"}},
	}
	filtered, audit := Apply(snap, pol, now)
	if len(filtered.Facts) != 2 {
		t.Fatalf("expected 2 remaining facts (1 suppressed, 1 expired waiver kept), got %d", len(filtered.Facts))
	}
	if audit.SuppressedCount != 1 || len(audit.ExpiredWaivers) != 1 || !strings.Contains(audit.ExpiredWaivers[0], "expired") {
		t.Fatalf("unexpected audit result: %+v", audit)
	}
	if audit.MissingExpiryCount != 1 {
		t.Fatalf("expected MissingExpiryCount=1, got %d", audit.MissingExpiryCount)
	}
	if filtered.Summary.FactCount != 2 || filtered.Summary.FactsBySev["CRITICAL"] != 1 || filtered.Summary.FactsBySev["MEDIUM"] != 1 {
		t.Fatalf("expected recomputed summary counts, got %+v", filtered.Summary)
	}

	// Segment-boundary matching: "test" must NOT waive "contest/auth.go".
	if matchPolicyPath("contest/auth.go", "test") {
		t.Fatal("expected segment-boundary mismatch for contest/auth.go vs test")
	}
	if !matchPolicyPath("pkg/test/auth.go", "test") || !matchPolicyPath("test/auth.go", "test") {
		t.Fatal("expected directory segment match for test/auth.go")
	}

	strictPol := Policy{
		Version:       1,
		RequireExpiry: true,
		IgnoreRules:   []Entry{{Value: "TRIVY-CVE-2026-1", Reason: "no expiry"}},
	}
	sf, sa := Apply(snap, strictPol, now)
	if len(sf.Facts) != 3 || sa.MissingExpiryCount != 1 || len(sa.ExpiredWaivers) != 1 || !strings.Contains(sa.ExpiredWaivers[0], "missing required expiry") {
		t.Fatalf("expected require_expiry to block waiver without expiry, got facts=%d audit=%+v", len(sf.Facts), sa)
	}
}
