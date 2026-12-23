package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h4-labs/casegraph/internal/store"
)

type hayabusaRow struct {
	Timestamp string `json:"Timestamp"`
	RuleTitle string `json:"RuleTitle"`
	Level     string `json:"Level"`
	Computer  string `json:"Computer"`
	Channel   string `json:"Channel"`
	EventID   any    `json:"EventID"`
	RecordID  any    `json:"RecordID"`
	RuleID    string `json:"RuleID"`
	EvtxFile  string `json:"EvtxFile"`
	Details   any    `json:"Details"`
}

// ParseHayabusa parses Hayabusa v4 dfir-timeline JSONL or JSON array output.
func ParseHayabusa(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return delta, nil
	}

	var rows []hayabusaRow
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rows); err != nil {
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
			if err := json.Unmarshal(line, &r); err != nil {
				continue
			}
			rows = append(rows, r)
		}
	}

	for i, r := range rows {
		src := resolveSourcePath(r.EvtxFile, pc)
		sha := pc.resolveEvidenceHash(r.EvtxFile, raw)
		recID := fmt.Sprint(r.RecordID)
		eid := fmt.Sprint(r.EventID)
		if recID == "" || recID == "<nil>" {
			recID = fmt.Sprintf("row-%d", i+1)
		}
		anchor := fmt.Sprintf("channel:%s:eid:%s:record:%s", r.Channel, eid, recID)
		ruleID := r.RuleID
		if ruleID == "" {
			ruleID = "HAYABUSA-ALERT"
		}
		links := []store.NodeRef{{Kind: "file", Key: src, Role: "source"}}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: src})
		if host := strings.TrimSpace(r.Computer); host != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "host", Key: strings.ToLower(host), Label: host})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "host", SrcKey: strings.ToLower(host), Rel: "logged_to",
				DstKind: "file", DstKey: src, EvidenceRef: "record:" + recID,
			})
			links = append(links, store.NodeRef{Kind: "host", Key: strings.ToLower(host), Role: "host"})
		}
		evKey := fmt.Sprintf("%s:%s:%s", r.Computer, r.Channel, recID)
		delta.Nodes = append(delta.Nodes, store.Node{
			Kind: "event", Key: evKey, Label: fmt.Sprintf("EID %s #%s", eid, recID),
			Meta: map[string]any{"timestamp": r.Timestamp, "channel": r.Channel, "event_id": eid},
		})
		links = append(links, store.NodeRef{Kind: "event", Key: evKey, Role: "event"})
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         ruleID,
			Severity:       hayabusaSeverity(r.Level),
			Title:          firstNonEmpty(r.RuleTitle, "Hayabusa detection EID "+eid),
			Detail:         fmt.Sprintf("%v", r.Details),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			ObservedAt:     r.Timestamp,
			Links:          links,
		})
	}
	return delta, nil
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
