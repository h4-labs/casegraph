package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// GenericEvent defines the open "casegraph.v1" JSONL contract so community YAML
// skills can integrate arbitrary CLI tools without recompiling Go.
type GenericEvent struct {
	Type        string         `json:"type"` // node | edge | fact
	Kind        string         `json:"kind,omitempty"`
	Key         string         `json:"key,omitempty"`
	Label       string         `json:"label,omitempty"`
	Meta        map[string]any `json:"meta,omitempty"`
	SrcKind     string         `json:"src_kind,omitempty"`
	SrcKey      string         `json:"src_key,omitempty"`
	Rel         string         `json:"rel,omitempty"`
	DstKind     string         `json:"dst_kind,omitempty"`
	DstKey      string         `json:"dst_key,omitempty"`
	EvidenceRef string         `json:"evidence_ref,omitempty"`
	RuleID      string         `json:"rule_id,omitempty"`
	Severity    string         `json:"severity,omitempty"`
	Title       string         `json:"title,omitempty"`
	Detail      string         `json:"detail,omitempty"`
	SourcePath  string         `json:"source_path,omitempty"`
	AnchorRef   string         `json:"anchor_ref,omitempty"`
	ObservedAt  string         `json:"observed_at,omitempty"`
	SHA256      string         `json:"sha256,omitempty"`
}

// ParseGenericJSONL parses open casegraph.v1 JSONL records.
func ParseGenericJSONL(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev GenericEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return delta, fmt.Errorf("casegraph-jsonl line %d: %w", lineNo, err)
		}
		switch strings.ToLower(ev.Type) {
		case "node":
			delta.Nodes = append(delta.Nodes, store.Node{Kind: ev.Kind, Key: ev.Key, Label: ev.Label, Meta: ev.Meta})
		case "edge":
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: ev.SrcKind, SrcKey: ev.SrcKey, Rel: ev.Rel,
				DstKind: ev.DstKind, DstKey: ev.DstKey, EvidenceRef: ev.EvidenceRef,
			})
		case "fact":
			sha := ev.SHA256
			if sha == "" {
				sha = pc.resolveEvidenceHash(ev.SourcePath, raw)
			}
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         firstNonEmpty(ev.RuleID, "EXT-FACT"),
				Severity:       firstNonEmpty(ev.Severity, "INFO"),
				Title:          redact.ScrubText(ev.Title),
				Detail:         redact.ScrubText(ev.Detail),
				SourcePath:     resolveSourcePath(ev.SourcePath, pc),
				EvidenceSHA256: sha,
				AnchorRef:      firstNonEmpty(ev.AnchorRef, fmt.Sprintf("line:%d", lineNo)),
				ObservedAt:     ev.ObservedAt,
			})
		default:
			return delta, fmt.Errorf("casegraph-jsonl line %d: unknown type %q", lineNo, ev.Type)
		}
	}
	return delta, sc.Err()
}
