package export

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/store"
)

// ToOCSFJSONL emits anchored facts as OCSF 1.3 Detection Finding events (class_uid 2004).
// Each line is a self-contained JSON object enriched with MITRE ATT&CK techniques,
// linked observables, and SHA-256 evidence digests.
func ToOCSFJSONL(snap store.Snapshot, version string) ([]byte, error) {
	nodeByID := map[int64]store.Node{}
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
	}

	var buf bytes.Buffer
	for _, f := range snap.Facts {
		ts := parseTimeMillis(f.ObservedAt)
		if ts == 0 {
			ts = parseTimeMillis(f.CreatedAt)
		}
		if ts == 0 {
			ts = time.Now().UTC().UnixMilli()
		}
		sevID, sevName := ocsfSeverity(f.Severity)
		techs := attack.MapFact(f.RuleID, f.Title, f.Detail)
		attacks := make([]map[string]any, 0, len(techs))
		for _, t := range techs {
			attacks = append(attacks, map[string]any{
				"technique": map[string]string{"uid": t.ID, "name": t.Name},
				"tactics":   []map[string]string{{"name": t.Tactic}},
			})
		}
		obs := make([]map[string]any, 0, len(f.LinkedNodeIDs))
		for _, nid := range f.LinkedNodeIDs {
			if n, ok := nodeByID[nid]; ok {
				obs = append(obs, map[string]any{
					"name":  n.Kind,
					"value": n.Key,
				})
			}
		}

		fileObj := map[string]any{
			"path": f.SourcePath,
		}
		if h := strings.ToLower(strings.TrimSpace(f.EvidenceSHA256)); len(h) == 64 && isHex(h) {
			fileObj["hashes"] = []map[string]string{
				{"algorithm": "SHA-256", "value": h},
			}
		}

		ev := map[string]any{
			"class_uid":    2004,
			"class_name":   "Detection Finding",
			"category_uid": 2,
			"activity_id":  1,
			"type_uid":     200401,
			"time":         ts,
			"time_iso":     time.UnixMilli(ts).UTC().Format(time.RFC3339),
			"severity_id":  sevID,
			"severity":     sevName,
			"message":      f.Title,
			"metadata": map[string]any{
				"version": "1.3.0",
				"product": map[string]string{
					"name":        "casegraph",
					"vendor_name": "h4-labs",
					"version":     version,
				},
			},
			"finding_info": map[string]any{
				"uid":   f.RuleID,
				"title": f.Title,
				"desc":  f.Detail,
			},
			"evidences": []map[string]any{
				{
					"file": fileObj,
					"data": map[string]string{
						"anchor_ref": f.AnchorRef,
						"collector":  f.SkillID,
					},
				},
			},
			"observables": obs,
			"attacks":     attacks,
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func ocsfSeverity(s string) (int, string) {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 5, "Critical"
	case "HIGH":
		return 4, "High"
	case "MEDIUM":
		return 3, "Medium"
	case "LOW":
		return 2, "Low"
	default:
		return 1, "Informational"
	}
}

func parseTimeMillis(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -07:00",
		"2006-01-02 15:04:05 -07:00",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().UnixMilli()
		}
	}
	return 0
}
