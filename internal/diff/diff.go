package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// EvidenceChange records an added, removed, or modified artifact hash between two cases.
type EvidenceChange struct {
	Path      string `json:"path"`
	Change    string `json:"change"` // ADDED | REMOVED | MODIFIED
	BeforeSHA string `json:"before_sha256,omitempty"`
	AfterSHA  string `json:"after_sha256,omitempty"`
}

// Report captures all dual-graph differences between baseline and current snapshots.
type Report struct {
	BeforeCase     string           `json:"before_case"`
	AfterCase      string           `json:"after_case"`
	EvidenceDiff   []EvidenceChange `json:"evidence_diff"`
	AddedNodes     []store.Node     `json:"added_nodes"`
	RemovedNodes   []store.Node     `json:"removed_nodes"`
	NewFacts       []store.Fact     `json:"new_facts"`
	ResolvedFacts  []store.Fact     `json:"resolved_facts"`
	NewCriticalCnt int              `json:"new_critical_count"`
	NewHighCnt     int              `json:"new_high_count"`
}

// Compare computes a deterministic diff between two case snapshots.
func Compare(before, after store.Snapshot) Report {
	rep := Report{
		BeforeCase:    before.Summary.Case.Name,
		AfterCase:     after.Summary.Case.Name,
		EvidenceDiff:  []EvidenceChange{},
		AddedNodes:    []store.Node{},
		RemovedNodes:  []store.Node{},
		NewFacts:      []store.Fact{},
		ResolvedFacts: []store.Fact{},
	}

	normPath := func(p, root string) string {
		return redact.StripBasePrefix(p, root)
	}

	bEv := map[string]string{}
	for _, e := range before.Evidence {
		bEv[normPath(e.Path, before.Summary.Case.TargetPath)] = e.SHA256
	}
	aEv := map[string]string{}
	for _, e := range after.Evidence {
		np := normPath(e.Path, after.Summary.Case.TargetPath)
		aEv[np] = e.SHA256
		if oldSHA, ok := bEv[np]; !ok {
			rep.EvidenceDiff = append(rep.EvidenceDiff, EvidenceChange{Path: np, Change: "ADDED", AfterSHA: e.SHA256})
		} else if oldSHA != e.SHA256 {
			rep.EvidenceDiff = append(rep.EvidenceDiff, EvidenceChange{Path: np, Change: "MODIFIED", BeforeSHA: oldSHA, AfterSHA: e.SHA256})
		}
	}
	for _, e := range before.Evidence {
		np := normPath(e.Path, before.Summary.Case.TargetPath)
		if _, ok := aEv[np]; !ok {
			rep.EvidenceDiff = append(rep.EvidenceDiff, EvidenceChange{Path: np, Change: "REMOVED", BeforeSHA: e.SHA256})
		}
	}
	sort.Slice(rep.EvidenceDiff, func(i, j int) bool { return rep.EvidenceDiff[i].Path < rep.EvidenceDiff[j].Path })

	normNodeKey := func(n store.Node, root string) string {
		if n.Kind == "file" || n.Kind == "workflow" || n.Kind == "agent_session" {
			return n.Kind + "\x00" + normPath(n.Key, root)
		}
		return n.Kind + "\x00" + n.Key
	}
	bNodes := map[string]store.Node{}
	for _, n := range before.Nodes {
		bNodes[normNodeKey(n, before.Summary.Case.TargetPath)] = n
	}
	aNodes := map[string]store.Node{}
	for _, n := range after.Nodes {
		k := normNodeKey(n, after.Summary.Case.TargetPath)
		aNodes[k] = n
		if _, ok := bNodes[k]; !ok {
			rep.AddedNodes = append(rep.AddedNodes, n)
		}
	}
	for k, n := range bNodes {
		if _, ok := aNodes[k]; !ok {
			rep.RemovedNodes = append(rep.RemovedNodes, n)
		}
	}

	factKey := func(f store.Fact, root string) string {
		return f.RuleID + "\x00" + strings.ToUpper(f.Severity) + "\x00" + normPath(f.SourcePath, root) + "\x00" + f.AnchorRef + "\x00" + f.EvidenceSHA256
	}
	bFacts := map[string]store.Fact{}
	for _, f := range before.Facts {
		bFacts[factKey(f, before.Summary.Case.TargetPath)] = f
	}
	aFacts := map[string]store.Fact{}
	for _, f := range after.Facts {
		k := factKey(f, after.Summary.Case.TargetPath)
		aFacts[k] = f
		if _, ok := bFacts[k]; !ok {
			rep.NewFacts = append(rep.NewFacts, f)
			switch f.Severity {
			case "CRITICAL":
				rep.NewCriticalCnt++
			case "HIGH":
				rep.NewHighCnt++
			}
		}
	}
	for k, f := range bFacts {
		if _, ok := aFacts[k]; !ok {
			rep.ResolvedFacts = append(rep.ResolvedFacts, f)
		}
	}
	sortNodes := func(ns []store.Node) {
		sort.Slice(ns, func(i, j int) bool {
			if ns[i].Kind != ns[j].Kind {
				return ns[i].Kind < ns[j].Kind
			}
			return ns[i].Key < ns[j].Key
		})
	}
	sortFacts := func(fs []store.Fact) {
		sort.Slice(fs, func(i, j int) bool {
			if fs[i].RuleID != fs[j].RuleID {
				return fs[i].RuleID < fs[j].RuleID
			}
			if fs[i].SourcePath != fs[j].SourcePath {
				return fs[i].SourcePath < fs[j].SourcePath
			}
			return fs[i].AnchorRef < fs[j].AnchorRef
		})
	}
	sortNodes(rep.AddedNodes)
	sortNodes(rep.RemovedNodes)
	sortFacts(rep.NewFacts)
	sortFacts(rep.ResolvedFacts)
	return rep
}

func escMD(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

// FormatMarkdown renders a sober diff summary.
func FormatMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Case Diff: %s -> %s\n\n", escMD(r.BeforeCase), escMD(r.AfterCase))
	fmt.Fprintf(&b, "- Evidence changes: %d\n", len(r.EvidenceDiff))
	fmt.Fprintf(&b, "- Entities: +%d / -%d\n", len(r.AddedNodes), len(r.RemovedNodes))
	fmt.Fprintf(&b, "- Facts: +%d new (%d CRITICAL, %d HIGH) / -%d resolved\n",
		len(r.NewFacts), r.NewCriticalCnt, r.NewHighCnt, len(r.ResolvedFacts))
	if len(r.EvidenceDiff) > 0 {
		b.WriteString("\n## Evidence Changes\n\n| Change | Path |\n|---|---|\n")
		for _, ec := range r.EvidenceDiff {
			fmt.Fprintf(&b, "| %s | `%s` |\n", ec.Change, escMD(ec.Path))
		}
	}
	if len(r.NewFacts) > 0 {
		b.WriteString("\n## New Facts\n\n| Severity | Rule | Title | Source | Anchor |\n|---|---|---|---|---|\n")
		for _, f := range r.NewFacts {
			fmt.Fprintf(&b, "| %s | `%s` | %s | `%s` | `%s` |\n", escMD(f.Severity), escMD(f.RuleID), escMD(f.Title), escMD(f.SourcePath), escMD(f.AnchorRef))
		}
	}
	if len(r.ResolvedFacts) > 0 {
		b.WriteString("\n## Resolved Facts\n\n| Severity | Rule | Source | Anchor |\n|---|---|---|---|\n")
		for _, f := range r.ResolvedFacts {
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | `%s` |\n", escMD(f.Severity), escMD(f.RuleID), escMD(f.SourcePath), escMD(f.AnchorRef))
		}
	}
	return b.String()
}
