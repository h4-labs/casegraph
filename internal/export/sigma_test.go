package export

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/store"
	"gopkg.in/yaml.v3"
)

func TestToSigmaYAML(t *testing.T) {
	h := strings.Repeat("a", 64)
	snap := store.Snapshot{
		Summary: store.Summary{Case: store.Case{Name: "demo", UpdatedAt: "2026-12-23T12:00:00Z"}},
		Nodes: []store.Node{
			{ID: 1, Kind: "hash", Key: h, Label: h[:12]},
			{ID: 2, Kind: "domain", Key: "beacon.example", Label: "beacon.example"},
			{ID: 3, Kind: "ip", Key: "93.184.216.34", Label: "93.184.216.34"},
			{ID: 4, Kind: "process", Key: `C:\Temp\ppldump.exe`, Label: "ppldump.exe"},
			{ID: 5, Kind: "ip", Key: "10.0.0.5", Label: "10.0.0.5"},
			{ID: 6, Kind: "ip", Key: "127.0.0.1", Label: "127.0.0.1"},
			{ID: 7, Kind: "process", Key: `C:\Windows\System32\powershell.exe`, Label: "powershell.exe"},
			{ID: 8, Kind: "ip", Key: "203.0.113.42", Label: "203.0.113.42"},
			{ID: 9, Kind: "process", Key: `"C:\Temp\loader.exe" https://cdn.example/drop.bin`, Label: "loader.exe"},
		},
		Facts: []store.Fact{
			{ID: 1, Severity: "HIGH", LinkedNodeIDs: []int64{1, 2, 3, 4, 5, 6, 7, 8, 9}},
		},
	}
	out, err := ToSigmaYAML(snap)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"Hashes|contains", "QueryName:", "QueryName|endswith", ".beacon.example", "selection_exact or selection_sub", "DestinationIp", "93.184.216.34", "ppldump.exe", "loader.exe", "attack.command-and-control", "Skipped 3 non-routable/private IP"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in Sigma YAML:\n%s", want, s)
		}
	}
	for _, ban := range []string{"10.0.0.5", "127.0.0.1", "203.0.113.42", "powershell.exe", "drop.bin"} {
		if strings.Contains(s, ban) {
			t.Fatalf("unexpected noisy observable %q in Sigma YAML:\n%s", ban, s)
		}
	}

	// Strict multi-document Sigma v2 structural validation.
	reUUID := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	validLevels := map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	docs := 0
	for {
		var r sigmaRule
		err := dec.Decode(&r)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid YAML doc %d: %v", docs, err)
		}
		docs++
		if !reUUID.MatchString(r.ID) {
			t.Fatalf("doc %d invalid UUIDv5 id: %q", docs, r.ID)
		}
		if r.Title == "" || r.Description == "" || len(r.Logsource) == 0 || len(r.FalsePositives) == 0 {
			t.Fatalf("doc %d missing required Sigma metadata: %+v", docs, r)
		}
		if !validLevels[r.Level] {
			t.Fatalf("doc %d invalid Sigma level: %q", docs, r.Level)
		}
		cond, _ := r.Detection["condition"].(string)
		if cond == "" {
			t.Fatalf("doc %d missing detection.condition", docs)
		}
		for _, tok := range strings.Fields(cond) {
			if tok == "or" || tok == "and" || tok == "not" {
				continue
			}
			if _, ok := r.Detection[tok]; !ok {
				t.Fatalf("doc %d detection.condition term %q missing in detection map: %+v", docs, tok, r.Detection)
			}
		}
		for _, tag := range r.Tags {
			if strings.Contains(tag, "_") {
				t.Fatalf("doc %d Sigma tag must use hyphens, not underscores: %q", docs, tag)
			}
		}
	}
	if docs != 4 {
		t.Fatalf("expected 4 Sigma rule docs, got %d", docs)
	}
}
