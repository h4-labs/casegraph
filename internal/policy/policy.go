package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
	"gopkg.in/yaml.v3"
)

// Policy defines declarative repo-level suppressions with mandatory expiry auditing.
type Policy struct {
	Version       int      `yaml:"version" json:"version"`
	RequireExpiry bool     `yaml:"require_expiry,omitempty" json:"require_expiry,omitempty"`
	IgnoreRules   []Entry  `yaml:"ignore_rules,omitempty" json:"ignore_rules,omitempty"`
	IgnorePaths   []Entry  `yaml:"ignore_paths,omitempty" json:"ignore_paths,omitempty"`
	IgnoreSecret  []Entry  `yaml:"ignore_secret_fps,omitempty" json:"ignore_secret_fps,omitempty"`
	FailOnChain   string   `yaml:"fail_on_chain,omitempty" json:"fail_on_chain,omitempty"`
	Playbook      string   `yaml:"playbook,omitempty" json:"playbook,omitempty"`
	Notes         []string `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// Entry suppresses a rule, path glob/substring, or 12-hex secret_fp until optional expiry.
type Entry struct {
	Value   string `yaml:"value" json:"value"`
	Reason  string `yaml:"reason,omitempty" json:"reason,omitempty"`
	Expires string `yaml:"expires,omitempty" json:"expires,omitempty"` // YYYY-MM-DD
}

// AuditResult summarizes how a policy filtered a snapshot while flagging expired waivers.
type AuditResult struct {
	SuppressedCount    int      `json:"suppressed_count"`
	ExpiredWaivers     []string `json:"expired_waivers,omitempty"`
	ActiveWaivers      int      `json:"active_waivers"`
	MissingExpiryCount int      `json:"missing_expiry_count,omitempty"`
	ActiveIgnoreRules  []string `json:"-"`
}

// Load parses a .casegraph.yml file strictly with KnownFields enabled.
func Load(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	return Parse(raw, path)
}

// Parse validates YAML policy bytes strictly with KnownFields enabled.
func Parse(raw []byte, origin string) (Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", origin, err)
	}
	return p, nil
}

// Discover looks for .casegraph.yml or .casegraph.yaml at root.
func Discover(root string) (Policy, string, bool, error) {
	for _, name := range []string{".casegraph.yml", ".casegraph.yaml"} {
		cand := filepath.Join(root, name)
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			p, lerr := Load(cand)
			return p, cand, true, lerr
		}
	}
	return Policy{}, "", false, nil
}

// Apply returns a filtered copy of snap with non-expired suppressions applied
// and reports any expired waivers so stale suppressions never hide risk silently.
func Apply(snap store.Snapshot, p Policy, now time.Time) (store.Snapshot, AuditResult) {
	var res AuditResult
	today := now.UTC().Truncate(24 * time.Hour)
	isExpired := func(label, exp string) bool {
		exp = strings.TrimSpace(exp)
		if exp == "" {
			res.MissingExpiryCount++
			if p.RequireExpiry {
				res.ExpiredWaivers = append(res.ExpiredWaivers, fmt.Sprintf("%s (missing required expiry)", label))
				return true
			}
			return false
		}
		t, err := time.Parse("2006-01-02", exp)
		if err != nil {
			res.ExpiredWaivers = append(res.ExpiredWaivers, fmt.Sprintf("%s (invalid expiry %q)", label, exp))
			return true
		}
		if today.After(t.UTC()) {
			res.ExpiredWaivers = append(res.ExpiredWaivers, fmt.Sprintf("%s (expired %s)", label, exp))
			return true
		}
		return false
	}

	var rules, paths, fps []Entry
	for _, e := range p.IgnoreRules {
		if strings.TrimSpace(e.Value) != "" && !isExpired("rule:"+e.Value, e.Expires) {
			rules = append(rules, e)
			res.ActiveIgnoreRules = append(res.ActiveIgnoreRules, strings.ToUpper(strings.TrimSpace(e.Value)))
			res.ActiveWaivers++
		}
	}
	for _, e := range p.IgnorePaths {
		if strings.TrimSpace(e.Value) != "" && !isExpired("path:"+e.Value, e.Expires) {
			paths = append(paths, e)
			res.ActiveWaivers++
		}
	}
	for _, e := range p.IgnoreSecret {
		if strings.TrimSpace(e.Value) != "" && !isExpired("secret_fp:"+e.Value, e.Expires) {
			fps = append(fps, e)
			res.ActiveWaivers++
		}
	}
	if len(rules) == 0 && len(paths) == 0 && len(fps) == 0 {
		return snap, res
	}

	nodeByID := map[int64]store.Node{}
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
	}

	kept := make([]store.Fact, 0, len(snap.Facts))
	for _, f := range snap.Facts {
		drop := false
		for _, r := range rules {
			if strings.EqualFold(f.RuleID, strings.TrimSpace(r.Value)) {
				drop = true
				break
			}
		}
		if !drop {
			sp := filepath.ToSlash(strings.ToLower(f.SourcePath))
			for _, pe := range paths {
				pat := filepath.ToSlash(strings.ToLower(strings.TrimSpace(pe.Value)))
				if pat == "" {
					continue
				}
				if matchPolicyPath(sp, pat) {
					drop = true
					break
				}
			}
		}
		if !drop && len(fps) > 0 {
			for _, nid := range f.LinkedNodeIDs {
				if n, ok := nodeByID[nid]; ok && n.Kind == "secret_fp" {
					for _, fe := range fps {
						if strings.EqualFold(n.Key, strings.TrimSpace(fe.Value)) {
							drop = true
							break
						}
					}
				}
				if drop {
					break
				}
			}
		}
		if drop {
			res.SuppressedCount++
			continue
		}
		kept = append(kept, f)
	}
	out := snap
	out.Facts = kept
	out.Summary.FactCount = len(kept)
	sevCounts := map[string]int{}
	for _, f := range kept {
		sevCounts[strings.ToUpper(f.Severity)]++
	}
	out.Summary.FactsBySev = sevCounts
	return out, res
}

func matchPolicyPath(slashPath, pat string) bool {
	if matched, _ := filepath.Match(pat, filepath.Base(slashPath)); matched {
		return true
	}
	if matched, _ := filepath.Match(pat, slashPath); matched {
		return true
	}
	cleanPat := strings.Trim(pat, "/")
	if cleanPat == "" {
		return false
	}
	// Exact directory/path segment boundary match (avoids "test" waiving "contest/auth.go").
	if slashPath == cleanPat || strings.HasPrefix(slashPath, cleanPat+"/") || strings.HasSuffix(slashPath, "/"+cleanPat) || strings.Contains(slashPath, "/"+cleanPat+"/") {
		return true
	}
	return false
}
