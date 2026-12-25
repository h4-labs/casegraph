package fleet

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/chains"
	"github.com/h4-labs/casegraph/internal/store"
)

// CaseRow summarizes one SQLite case database in a multi-case fleet sweep.
type CaseRow struct {
	Name             string `json:"name"`
	DBPath           string `json:"db_path"`
	FactCount        int    `json:"fact_count"`
	ChainCount       int    `json:"chain_count"`
	CorrelatedChains int    `json:"correlated_chains"`
	MaxSeverity      string `json:"max_severity"`
	CriticalFacts    int    `json:"critical_facts"`
	HighFacts        int    `json:"high_facts"`
}

// SharedObservable flags a credential fingerprint, dependency, CVE, hash,
// domain, or IP appearing across two or more cases.
type SharedObservable struct {
	Kind      string   `json:"kind"`
	Key       string   `json:"key"`
	Label     string   `json:"label"`
	CaseCount int      `json:"case_count"`
	Cases     []string `json:"cases"`
}

// SkippedDB records a case database that failed to open or load during fleet aggregation.
type SkippedDB struct {
	DBPath string `json:"db_path"`
	Reason string `json:"reason"`
}

// Report aggregates portfolio risk and cross-case choke points.
type Report struct {
	Cases            []CaseRow          `json:"cases"`
	SkippedDBs       []SkippedDB        `json:"skipped_dbs,omitempty"`
	TotalFacts       int                `json:"total_facts"`
	TotalChains      int                `json:"total_chains"`
	TotalCorrelated  int                `json:"total_correlated"`
	SharedObservable []SharedObservable `json:"shared_observables"`
}

var shareableKinds = map[string]bool{
	"secret_fp": true,
	"package":   true,
	"cve":       true,
	"hash":      true,
	"domain":    true,
	"ip":        true,
}

// Aggregate scans dbPaths (or discovers *.db under rootDir) and correlates
// shared high-signal observables across cases without merging case databases.
func Aggregate(ctx context.Context, dbPaths []string) (Report, error) {
	rep := Report{Cases: []CaseRow{}, SharedObservable: []SharedObservable{}}
	type obsKey struct{ kind, key string }
	obsCases := map[obsKey]map[string]bool{}
	obsLabel := map[obsKey]string{}

	sort.Strings(dbPaths)
	for _, p := range dbPaths {
		st, err := store.OpenReadOnly(p)
		if err != nil {
			rep.SkippedDBs = append(rep.SkippedDBs, SkippedDB{DBPath: p, Reason: err.Error()})
			continue
		}
		c, cerr := st.GetDefaultCase(ctx)
		if cerr != nil {
			_ = st.Close()
			rep.SkippedDBs = append(rep.SkippedDBs, SkippedDB{DBPath: p, Reason: cerr.Error()})
			continue
		}
		snap, serr := st.GetSnapshot(ctx, c.ID)
		_ = st.Close()
		if serr != nil {
			rep.SkippedDBs = append(rep.SkippedDBs, SkippedDB{DBPath: p, Reason: serr.Error()})
			continue
		}
		ch := chains.Analyze(snap)
		row := CaseRow{
			Name:             c.Name,
			DBPath:           p,
			FactCount:        len(snap.Facts),
			ChainCount:       ch.ChainCount,
			CorrelatedChains: ch.CorrelatedChains,
			MaxSeverity:      ch.MaxChainSeverity,
			CriticalFacts:    snap.Summary.FactsBySev["CRITICAL"],
			HighFacts:        snap.Summary.FactsBySev["HIGH"],
		}
		rep.Cases = append(rep.Cases, row)
		rep.TotalFacts += row.FactCount
		rep.TotalChains += row.ChainCount
		rep.TotalCorrelated += row.CorrelatedChains

		active := map[int64]bool{}
		for _, f := range snap.Facts {
			if strings.EqualFold(f.Severity, "INFO") {
				continue
			}
			for _, nid := range f.LinkedNodeIDs {
				active[nid] = true
			}
		}
		caseIDKey := fmt.Sprintf("%s\x00%s", c.Name, p)
		for _, n := range snap.Nodes {
			if !active[n.ID] || !shareableKinds[n.Kind] {
				continue
			}
			ok := obsKey{n.Kind, n.Key}
			if obsCases[ok] == nil {
				obsCases[ok] = map[string]bool{}
				obsLabel[ok] = n.Label
			}
			obsCases[ok][caseIDKey] = true
		}
	}

	sort.Slice(rep.Cases, func(i, j int) bool {
		if rep.Cases[i].CorrelatedChains != rep.Cases[j].CorrelatedChains {
			return rep.Cases[i].CorrelatedChains > rep.Cases[j].CorrelatedChains
		}
		if rep.Cases[i].CriticalFacts != rep.Cases[j].CriticalFacts {
			return rep.Cases[i].CriticalFacts > rep.Cases[j].CriticalFacts
		}
		return rep.Cases[i].Name < rep.Cases[j].Name
	})

	for k, cs := range obsCases {
		if len(cs) < 2 {
			continue
		}
		names := make([]string, 0, len(cs))
		for n := range cs {
			cname, _, _ := strings.Cut(n, "\x00")
			names = append(names, cname)
		}
		sort.Strings(names)
		rep.SharedObservable = append(rep.SharedObservable, SharedObservable{
			Kind:      k.kind,
			Key:       k.key,
			Label:     obsLabel[k],
			CaseCount: len(names),
			Cases:     names,
		})
	}
	sort.Slice(rep.SharedObservable, func(i, j int) bool {
		if rep.SharedObservable[i].CaseCount != rep.SharedObservable[j].CaseCount {
			return rep.SharedObservable[i].CaseCount > rep.SharedObservable[j].CaseCount
		}
		if rep.SharedObservable[i].Kind != rep.SharedObservable[j].Kind {
			return rep.SharedObservable[i].Kind < rep.SharedObservable[j].Kind
		}
		return rep.SharedObservable[i].Key < rep.SharedObservable[j].Key
	})
	return rep, nil
}

// DiscoverDBs recursively collects *.db files under root (bounded to 500 DBs).
func DiscoverDBs(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".db") {
			out = append(out, p)
			if len(out) >= 500 {
				return filepath.SkipAll
			}
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// FormatText renders a compact fleet portfolio summary.
func FormatText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FLEET: %d case(s) | %d total fact(s) | %d attack chain(s) | %d correlated | %d shared observable(s)\n\n",
		len(r.Cases), r.TotalFacts, r.TotalChains, r.TotalCorrelated, len(r.SharedObservable))
	for _, c := range r.Cases {
		fmt.Fprintf(&b, "  %-24s [%-8s] facts=%-3d chains=%-2d corr=%-2d crit=%-2d high=%-2d\n",
			c.Name, c.MaxSeverity, c.FactCount, c.ChainCount, c.CorrelatedChains, c.CriticalFacts, c.HighFacts)
	}
	if len(r.SharedObservable) > 0 {
		b.WriteString("\nCross-Case Shared Observables:\n")
		for _, so := range r.SharedObservable {
			fmt.Fprintf(&b, "  %-10s %-30s in %d case(s): %s\n", so.Kind, so.Label, so.CaseCount, strings.Join(so.Cases, ", "))
		}
	}
	if len(r.SkippedDBs) > 0 {
		fmt.Fprintf(&b, "\nSkipped / Unreadable DBs (%d):\n", len(r.SkippedDBs))
		for _, sk := range r.SkippedDBs {
			fmt.Fprintf(&b, "  - %s: %s\n", sk.DBPath, sk.Reason)
		}
	}
	return b.String()
}

// FormatMarkdown renders a Markdown table suitable for executive/SOC rollups.
func FormatMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet Security Summary\n\n")
	fmt.Fprintf(&b, "- Cases: `%d`\n- Total facts: `%d`\n- Attack chains: `%d` (`%d` correlated)\n- Shared observables: `%d`\n\n",
		len(r.Cases), r.TotalFacts, r.TotalChains, r.TotalCorrelated, len(r.SharedObservable))
	b.WriteString("## Cases\n\n| Case | Max Severity | Facts | Chains | Correlated | Critical | High |\n|---|---|---:|---:|---:|---:|---:|\n")
	for _, c := range r.Cases {
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %d | %d | %d |\n",
			c.Name, c.MaxSeverity, c.FactCount, c.ChainCount, c.CorrelatedChains, c.CriticalFacts, c.HighFacts)
	}
	if len(r.SharedObservable) > 0 {
		b.WriteString("\n## Cross-Case Shared Observables\n\n| Kind | Observable | Cases | Present In |\n|---|---|---:|---|\n")
		for _, so := range r.SharedObservable {
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | %s |\n", so.Kind, so.Label, so.CaseCount, strings.Join(so.Cases, ", "))
		}
	}
	if len(r.SkippedDBs) > 0 {
		fmt.Fprintf(&b, "\nSkipped / Unreadable DBs (%d):\n", len(r.SkippedDBs))
		for _, sk := range r.SkippedDBs {
			fmt.Fprintf(&b, "  - %s: %s\n", sk.DBPath, sk.Reason)
		}
	}
	return b.String()
}
