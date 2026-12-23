package export

import (
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
)

func TestToSigmaYAML(t *testing.T) {
	h := strings.Repeat("a", 64)
	snap := store.Snapshot{
		Summary: store.Summary{Case: store.Case{Name: "demo", UpdatedAt: "2026-12-23T12:00:00Z"}},
		Nodes: []store.Node{
			{ID: 1, Kind: "hash", Key: h, Label: h[:12]},
			{ID: 2, Kind: "domain", Key: "beacon.example", Label: "beacon.example"},
			{ID: 3, Kind: "ip", Key: "203.0.113.42", Label: "203.0.113.42"},
			{ID: 4, Kind: "process", Key: `C:\Temp\ppldump.exe`, Label: "ppldump.exe"},
			{ID: 5, Kind: "ip", Key: "10.0.0.5", Label: "10.0.0.5"},
			{ID: 6, Kind: "ip", Key: "127.0.0.1", Label: "127.0.0.1"},
			{ID: 7, Kind: "process", Key: `C:\Windows\System32\powershell.exe`, Label: "powershell.exe"},
		},
		Facts: []store.Fact{
			{ID: 1, Severity: "HIGH", LinkedNodeIDs: []int64{1, 2, 3, 4, 5, 6, 7}},
		},
	}
	out, err := ToSigmaYAML(snap)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"Hashes|contains", "QueryName|endswith", "DestinationIp", "203.0.113.42", "ppldump.exe", "attack.command-and-control", "Skipped 2 non-routable/private IP"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in Sigma YAML:\n%s", want, s)
		}
	}
	for _, ban := range []string{"10.0.0.5", "127.0.0.1", "powershell.exe"} {
		if strings.Contains(s, ban) {
			t.Fatalf("unexpected noisy observable %q in Sigma YAML:\n%s", ban, s)
		}
	}
}
