package timeline

import "testing"

func FuzzParseTimestamp(f *testing.F) {
	f.Add("2026-12-23T10:00:00Z")
	f.Add("2019-03-19 23:34:25.894 +00:00")
	f.Add("1766491200.5")
	f.Add("2026-12-23T10:00:00.000000+0000")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseTimestamp(s)
	})
}
