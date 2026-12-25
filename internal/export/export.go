package export

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/store"
)

// ToJSON renders the complete dual-graph snapshot as indented JSON.
func ToJSON(snap store.Snapshot) ([]byte, error) {
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ToSARIF renders anchored facts as a SARIF 2.1.0 report compatible with code-scanning viewers.
func ToSARIF(snap store.Snapshot, version string) ([]byte, error) {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string         `json:"id"`
		ShortDescription msg            `json:"shortDescription"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type physLoc struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	}
	type loc struct {
		PhysicalLocation physLoc `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string         `json:"ruleId"`
		Level               string         `json:"level"`
		Message             msg            `json:"message"`
		Locations           []loc          `json:"locations"`
		PartialFingerprints map[string]any `json:"partialFingerprints,omitempty"`
	}

	rulesMap := map[string]rule{}
	results := make([]result, 0, len(snap.Facts))
	for _, f := range snap.Facts {
		if _, ok := rulesMap[f.RuleID]; !ok {
			var props map[string]any
			if techs := attack.MapFact(f.RuleID, f.Title, f.Detail); len(techs) > 0 {
				tags := make([]string, 0, len(techs))
				for _, t := range techs {
					tags = append(tags, "attack."+strings.ToLower(t.ID))
				}
				props = map[string]any{"tags": tags}
			}
			rulesMap[f.RuleID] = rule{ID: f.RuleID, ShortDescription: msg{Text: f.Title}, Properties: props}
		}
		var l loc
		l.PhysicalLocation.ArtifactLocation.URI = encodeSARIFURI(f.SourcePath)
		results = append(results, result{
			RuleID:    f.RuleID,
			Level:     sarifLevel(f.Severity),
			Message:   msg{Text: fmt.Sprintf("%s (anchor=%s, sha256=%s) %s", f.Title, f.AnchorRef, sha12Prefix(f.EvidenceSHA256), f.Detail)},
			Locations: []loc{l},
			PartialFingerprints: map[string]any{
				"evidenceSha256": f.EvidenceSHA256,
				"anchorRef":      f.AnchorRef,
			},
		})
	}
	rules := make([]rule, 0, len(rulesMap))
	for _, r := range rulesMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "casegraph",
						"version": version,
						"rules":   rules,
					},
				},
				"results": results,
			},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ToDOT exports the Entity Graph and Investigation Graph links as Graphviz DOT.
func ToDOT(snap store.Snapshot) string {
	var b strings.Builder
	b.WriteString("digraph casegraph {\n")
	b.WriteString("  rankdir=LR;\n")
	b.WriteString("  node [shape=box fontname=\"monospace\" fontsize=10];\n")
	for _, n := range snap.Nodes {
		fmt.Fprintf(&b, "  n%d [label=\"%s\\n%s\"];\n", n.ID, dotEscape(n.Kind), dotEscape(n.Label))
	}
	for _, e := range snap.Edges {
		fmt.Fprintf(&b, "  n%d -> n%d [label=\"%s\"];\n", e.SrcNodeID, e.DstNodeID, dotEscape(e.Rel))
	}
	for _, f := range snap.Facts {
		fmt.Fprintf(&b, "  f%d [shape=note label=\"[%s] %s\"];\n", f.ID, dotEscape(f.Severity), dotEscape(f.RuleID))
		for _, nid := range f.LinkedNodeIDs {
			fmt.Fprintf(&b, "  f%d -> n%d [style=dashed];\n", f.ID, nid)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// ToMarkdown renders a sober, evidence-anchored Markdown summary.
func ToMarkdown(snap store.Snapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Case Report: %s\n\n", snap.Summary.Case.Name)
	fmt.Fprintf(&b, "- Target: `%s`\n", snap.Summary.Case.TargetPath)
	fmt.Fprintf(&b, "- Entities: %d nodes, %d edges\n", snap.Summary.NodeCount, snap.Summary.EdgeCount)
	fmt.Fprintf(&b, "- Evidence files hashed: %d\n", snap.Summary.EvidenceCount)
	fmt.Fprintf(&b, "- Skill runs: %d\n", snap.Summary.RunCount)
	fmt.Fprintf(&b, "- Anchored facts: %d\n\n", snap.Summary.FactCount)

	b.WriteString("## Skill Runs\n\n")
	b.WriteString("| ID | Skill | Status | Exit | Stdout SHA-256 |\n")
	b.WriteString("|---:|---|---|---:|---|\n")
	for _, r := range snap.SkillRuns {
		h := r.StdoutSHA256
		if len(h) > 12 {
			h = h[:12]
		}
		fmt.Fprintf(&b, "| %d | `%s` | %s | %d | `%s` |\n", r.ID, r.SkillID, r.Status, r.ExitCode, h)
	}

	b.WriteString("\n## Anchored Facts\n\n")
	if len(snap.Facts) == 0 {
		b.WriteString("No facts recorded.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | ATT&CK | Title | Source | Anchor | SHA-256 |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, f := range snap.Facts {
		techs := attack.MapFact(f.RuleID, f.Title, f.Detail)
		tids := make([]string, 0, len(techs))
		for _, t := range techs {
			tids = append(tids, t.ID)
		}
		attackCol := "-"
		if len(tids) > 0 {
			attackCol = strings.Join(tids, ", ")
		}
		fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s | `%s` | `%s` | `%s` |\n",
			f.Severity, f.RuleID, attackCol, mdPipeEscape(f.Title), mdPipeEscape(f.SourcePath), mdPipeEscape(f.AnchorRef), sha12Prefix(f.EvidenceSHA256))
	}
	return b.String()
}

func sarifLevel(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	default:
		return "note"
	}
}

func dotEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ", "\r", " ")
	return r.Replace(s)
}

func mdPipeEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ")
}

func sha12Prefix(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func encodeSARIFURI(p string) string {
	s := strings.ReplaceAll(p, `\`, "/")
	prefix := ""
	if len(s) >= 2 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		prefix = s[:2]
		s = s[2:]
	}
	parts := strings.Split(s, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		parts[i] = url.PathEscape(seg)
	}
	return prefix + strings.Join(parts, "/")
}
