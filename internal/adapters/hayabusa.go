package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type hayabusaRow struct {
	Timestamp    string   `json:"Timestamp"`
	RuleTitle    string   `json:"RuleTitle"`
	Level        string   `json:"Level"`
	Computer     string   `json:"Computer"`
	Channel      string   `json:"Channel"`
	EventID      any      `json:"EventID"`
	RecordID     any      `json:"RecordID"`
	RuleID       string   `json:"RuleID"`
	RuleFile     string   `json:"RuleFile"`
	EvtxFile     string   `json:"EvtxFile"`
	MitreTactics []string `json:"MitreTactics"`
	MitreTags    []string `json:"MitreTags"`
	Details      any      `json:"Details"`
}

var reSHA256Field = regexp.MustCompile(`(?i)\bSHA256=([0-9a-f]{64})\b`)

// ParseHayabusa parses Hayabusa v4.x dfir-timeline JSONL or JSON array output,
// extracting host, user, process, SHA-256 hash, and event entities plus upstream
// MitreTags/MitreTactics directly into anchored facts.
func ParseHayabusa(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return delta, nil
	}

	var rows []hayabusaRow
	if trimmed[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&rows); err != nil {
			return delta, fmt.Errorf("parse hayabusa json array: %w", err)
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var r hayabusaRow
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.UseNumber()
			if err := dec.Decode(&r); err != nil {
				continue
			}
			rows = append(rows, r)
		}
		if err := sc.Err(); err != nil {
			return delta, fmt.Errorf("scan hayabusa jsonl: %w", err)
		}
	}

	for i, r := range rows {
		src := resolveSourcePath(r.EvtxFile, pc)
		sha := pc.resolveEvidenceHash(r.EvtxFile, raw)
		recID := formatScalarID(r.RecordID)
		eid := formatScalarID(r.EventID)
		if recID == "" || recID == "<nil>" {
			recID = fmt.Sprintf("row-%d", i+1)
		}
		anchor := fmt.Sprintf("channel:%s:eid:%s:record:%s", r.Channel, eid, recID)

		ruleID := strings.TrimSpace(r.RuleID)
		if ruleID == "" {
			ruleID = "HAYABUSA-ALERT"
		} else if !strings.HasPrefix(strings.ToUpper(ruleID), "HAYABUSA-") {
			ruleID = "HAYABUSA-" + strings.ToUpper(ruleID)
		}

		links := []store.NodeRef{{Kind: "file", Key: src, Role: "source"}}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})

		hostKey := strings.ToLower(strings.TrimSpace(r.Computer))
		if hostKey != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "host", Key: hostKey, Label: strings.TrimSpace(r.Computer)})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "host", SrcKey: hostKey, Rel: "logged_to",
				DstKind: "file", DstKey: src, EvidenceRef: "record:" + recID,
			})
			links = append(links, store.NodeRef{Kind: "host", Key: hostKey, Role: "host"})
		}

		evKey := fmt.Sprintf("%s:%s:%s", hostKey, r.Channel, recID)
		tsNorm := normalizeHayabusaTime(r.Timestamp)
		delta.Nodes = append(delta.Nodes, store.Node{
			Kind: "event", Key: evKey, Label: fmt.Sprintf("EID %s #%s", eid, recID),
			Meta: map[string]any{"timestamp": tsNorm, "channel": r.Channel, "event_id": eid, "rule_file": r.RuleFile},
		})
		links = append(links, store.NodeRef{Kind: "event", Key: evKey, Role: "event"})

		detailText := formatHayabusaDetails(r.Details)
		if dm, ok := r.Details.(map[string]any); ok {
			if usr := stringField(dm, "User", "SubjectUserName", "TargetUserName"); usr != "" && usr != "-" {
				uKey := strings.ToLower(usr)
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "user", Key: uKey, Label: usr})
				if hostKey != "" {
					delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "user", SrcKey: uKey, Rel: "active_on", DstKind: "host", DstKey: hostKey, EvidenceRef: "record:" + recID})
				}
				links = append(links, store.NodeRef{Kind: "user", Key: uKey, Role: "user"})
			}
			proc := stringField(dm, "Proc", "Image", "TgtProc")
			srcProc := stringField(dm, "SrcProc", "ParentImage")
			if proc != "" {
				pKey := strings.ToLower(proc)
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "process", Key: pKey, Label: winBase(proc)})
				if hostKey != "" {
					delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "host", SrcKey: hostKey, Rel: "ran_process", DstKind: "process", DstKey: pKey, EvidenceRef: "record:" + recID})
				}
				links = append(links, store.NodeRef{Kind: "process", Key: pKey, Role: "process"})
			}
			if srcProc != "" {
				spKey := strings.ToLower(srcProc)
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "process", Key: spKey, Label: winBase(srcProc)})
				if proc != "" {
					delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "process", SrcKey: spKey, Rel: "interacted_with", DstKind: "process", DstKey: strings.ToLower(proc), EvidenceRef: "record:" + recID})
				}
				links = append(links, store.NodeRef{Kind: "process", Key: spKey, Role: "source_process"})
			}
			if hashes := stringField(dm, "Hashes"); hashes != "" {
				if m := reSHA256Field.FindStringSubmatch(hashes); len(m) == 2 {
					hHex := strings.ToLower(m[1])
					delta.Nodes = append(delta.Nodes, store.Node{Kind: "hash", Key: hHex, Label: "sha256:" + hHex[:16]})
					if proc != "" {
						delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "process", SrcKey: strings.ToLower(proc), Rel: "has_sha256", DstKind: "hash", DstKey: hHex, EvidenceRef: "record:" + recID})
					}
					links = append(links, store.NodeRef{Kind: "hash", Key: hHex, Role: "process_hash"})
				}
			}
		}

		// Preserve upstream ATT&CK tags verbatim so internal/attack uses real rule metadata.
		var tags []string
		for _, mt := range r.MitreTags {
			if t := strings.TrimSpace(mt); t != "" {
				tags = append(tags, "attack:"+strings.ToUpper(t))
			}
		}
		for _, tac := range r.MitreTactics {
			if t := strings.TrimSpace(tac); t != "" {
				tags = append(tags, "tactic:"+t)
			}
		}
		if len(tags) > 0 {
			if detailText != "" {
				detailText += " | "
			}
			detailText += strings.Join(tags, " ")
		}

		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         ruleID,
			Severity:       hayabusaSeverity(r.Level),
			Title:          firstNonEmpty(r.RuleTitle, "Hayabusa detection EID "+eid),
			Detail:         redact.ScrubText(detailText),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			ObservedAt:     tsNorm,
			Links:          links,
		})
	}
	return delta, nil
}

func formatHayabusaDetails(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case string:
		return tv
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			val := strings.TrimSpace(fmt.Sprint(tv[k]))
			if val == "" || val == "<nil>" || val == "-" {
				continue
			}
			parts = append(parts, k+"="+val)
		}
		return strings.Join(parts, "; ")
	default:
		return fmt.Sprintf("%v", v)
	}
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func formatScalarID(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case float64:
		return fmt.Sprintf("%.0f", tv)
	case int64:
		return fmt.Sprintf("%d", tv)
	case int:
		return fmt.Sprintf("%d", tv)
	case json.Number:
		return tv.String()
	default:
		s := strings.TrimSpace(fmt.Sprint(tv))
		if s == "<nil>" {
			return ""
		}
		return s
	}
}

func winBase(p string) string {
	p = strings.ReplaceAll(p, `\`, `/`)
	return filepath.Base(p)
}

func normalizeHayabusaTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -07:00",
		"2006-01-02 15:04:05 -07:00",
		"2006-01-02 15:04:05.999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return raw
}

func hayabusaSeverity(lvl string) string {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "crit", "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "med", "medium":
		return "MEDIUM"
	case "low":
		return "LOW"
	default:
		return "INFO"
	}
}
