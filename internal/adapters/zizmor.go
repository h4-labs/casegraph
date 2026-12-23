package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type zizmorFinding struct {
	Ident          string `json:"ident"`
	Desc           string `json:"desc"`
	URL            string `json:"url"`
	Ignored        bool   `json:"ignored"`
	Determinations struct {
		Confidence string `json:"confidence"`
		Severity   string `json:"severity"`
		Persona    string `json:"persona"`
	} `json:"determinations"`
	Locations []struct {
		Symbolic struct {
			Key struct {
				Local *struct {
					VerbatimPath string `json:"verbatim_path"`
				} `json:"Local"`
			} `json:"key"`
			Annotation string `json:"annotation"`
			Kind       string `json:"kind"`
		} `json:"symbolic"`
		Concrete struct {
			Location struct {
				StartPoint struct {
					Row    int `json:"row"`
					Column int `json:"column"`
				} `json:"start_point"`
				EndPoint struct {
					Row    int `json:"row"`
					Column int `json:"column"`
				} `json:"end_point"`
			} `json:"location"`
		} `json:"concrete"`
	} `json:"locations"`
}

// ParseZizmor parses "zizmor --offline --format json" (v1.33+) output.
func ParseZizmor(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return delta, nil
	}
	var findings []zizmorFinding
	if err := json.Unmarshal(raw, &findings); err != nil {
		return delta, fmt.Errorf("parse zizmor json: %w", err)
	}
	for i, fn := range findings {
		if fn.Ignored {
			continue
		}
		var rawPath, annotation string
		row := 0
		endRow := 0
		for _, loc := range fn.Locations {
			if loc.Symbolic.Kind == "Primary" || rawPath == "" {
				if loc.Symbolic.Key.Local != nil {
					rawPath = loc.Symbolic.Key.Local.VerbatimPath
				}
				annotation = loc.Symbolic.Annotation
				row = loc.Concrete.Location.StartPoint.Row + 1 // zizmor rows are 0-indexed
				endRow = loc.Concrete.Location.EndPoint.Row + 1
				if loc.Symbolic.Kind == "Primary" {
					break
				}
			}
		}
		src := resolveSourcePath(rawPath, pc)
		sha := pc.resolveEvidenceHash(rawPath, raw)
		anchor := fmt.Sprintf("line:%d-%d:audit:%s", row, endRow, fn.Ident)
		if row <= 0 {
			anchor = fmt.Sprintf("finding:%d:audit:%s", i+1, fn.Ident)
		}
		detail := fn.Desc
		if annotation != "" {
			detail += " — " + annotation
		}
		if fn.Determinations.Confidence != "" {
			detail += fmt.Sprintf(" (confidence=%s)", fn.Determinations.Confidence)
		}
		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "file", Key: src, Label: filepath.Base(src)},
			store.Node{Kind: "workflow", Key: src, Label: filepath.Base(src), Meta: map[string]any{"source": "zizmor"}},
		)
		delta.Edges = append(delta.Edges, store.EdgeInput{
			SrcKind: "file", SrcKey: src, Rel: "defines_workflow", DstKind: "workflow", DstKey: src, EvidenceRef: anchor,
		})
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "ZIZMOR-" + strings.ToUpper(strings.ReplaceAll(fn.Ident, "_", "-")),
			Severity:       fn.Determinations.Severity,
			Title:          redact.ScrubText(fn.Ident + ": " + fn.Desc),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			Links: []store.NodeRef{
				{Kind: "workflow", Key: src, Role: "workflow"},
				{Kind: "file", Key: src, Role: "source"},
			},
		})
	}
	return delta, nil
}
