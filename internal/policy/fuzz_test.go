package policy

import (
	"testing"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
)

func FuzzPolicyLoadAndApply(f *testing.F) {
	f.Add([]byte("version: 1\nignore_rules:\n  - value: ZIZMOR-UNPINNED-USES\n    expires: 2027-01-01\n"))
	f.Add([]byte("unknown_field: true\n"))
	now := time.Unix(1798000000, 0).UTC()
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			return
		}
		if p, err := Parse(raw, "fuzz.yml"); err == nil {
			_, _ = Apply(store.Snapshot{}, p, now)
		}
	})
}
