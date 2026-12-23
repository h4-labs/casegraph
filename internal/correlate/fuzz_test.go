package correlate

import "testing"

func FuzzParseRule(f *testing.F) {
	f.Add([]byte("id: CORR-X\ntitle: Demo\nseverity: HIGH\nkind: co_occurrence\n"))
	f.Add([]byte("id: BAD\nkind: unknown\n"))
	f.Add([]byte("{{{"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseRule(data, "fuzz.yaml")
	})
}
