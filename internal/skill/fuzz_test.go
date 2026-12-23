package skill

import "testing"

func FuzzParseSpec(f *testing.F) {
	f.Add([]byte("id: demo\nname: Demo\nparser: casegraph-jsonl\nbinaries: [demo]\nargs: [\"{{target}}\"]\n"))
	f.Add([]byte("id: ../bad\nbinaries: [sh]\n"))
	f.Add([]byte("{{{invalid"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseSpec(data, "fuzz.yaml")
	})
}
