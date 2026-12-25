package correlate

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/store"
	"gopkg.in/yaml.v3"
)

// Rule defines a declarative multi-tool correlation rule over the dual graph.
type Rule struct {
	ID                    string   `yaml:"id" json:"id"`
	Title                 string   `yaml:"title" json:"title"`
	Severity              string   `yaml:"severity" json:"severity"`
	Kind                  string   `yaml:"kind" json:"kind"` // shared_entity_multi_skill | fact_match | co_occurrence | text_hits_network_entity
	Description           string   `yaml:"description" json:"description"`
	EntityKind            string   `yaml:"entity_kind,omitempty" json:"entity_kind,omitempty"`
	MinSkills             int      `yaml:"min_skills,omitempty" json:"min_skills,omitempty"`
	RulePrefix            string   `yaml:"rule_prefix,omitempty" json:"rule_prefix,omitempty"`
	DetailContainsAny     []string `yaml:"detail_contains_any,omitempty" json:"detail_contains_any,omitempty"`
	PrimaryRulePrefixes   []string `yaml:"primary_rule_prefixes,omitempty" json:"primary_rule_prefixes,omitempty"`
	SecondaryRulePrefixes []string `yaml:"secondary_rule_prefixes,omitempty" json:"secondary_rule_prefixes,omitempty"`
	SecondaryContainsAny  []string `yaml:"secondary_contains_any,omitempty" json:"secondary_contains_any,omitempty"`
	SourceSkills          []string `yaml:"source_skills,omitempty" json:"source_skills,omitempty"`
	NetworkKinds          []string `yaml:"network_kinds,omitempty" json:"network_kinds,omitempty"`
}

var validKinds = map[string]bool{
	"shared_entity_multi_skill": true,
	"shared_entity_rule_pair":   true,
	"fact_match":                true,
	"co_occurrence":             true,
	"text_hits_network_entity":  true,
}

// ParseRule strictly validates a single YAML correlation rule.
func ParseRule(data []byte, origin string) (Rule, error) {
	var r Rule
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return Rule{}, fmt.Errorf("parse correlation %s: %w", origin, err)
	}
	r.ID = strings.TrimSpace(r.ID)
	if r.ID == "" || strings.TrimSpace(r.Title) == "" {
		return Rule{}, fmt.Errorf("invalid correlation %s: id and title required", origin)
	}
	if !validKinds[r.Kind] {
		return Rule{}, fmt.Errorf("invalid correlation %s: unknown kind %q", origin, r.Kind)
	}
	if strings.TrimSpace(r.Severity) != "" {
		switch strings.ToUpper(strings.TrimSpace(r.Severity)) {
		case "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL":
		default:
			return Rule{}, fmt.Errorf("invalid correlation %s: invalid severity %q", origin, r.Severity)
		}
	}
	if (r.Kind == "shared_entity_multi_skill" || r.Kind == "shared_entity_rule_pair") && strings.TrimSpace(r.EntityKind) == "" {
		return Rule{}, fmt.Errorf("invalid correlation %s: entity_kind required for %s", origin, r.Kind)
	}
	for _, list := range [][]string{r.DetailContainsAny, r.PrimaryRulePrefixes, r.SecondaryRulePrefixes, r.SecondaryContainsAny} {
		for _, item := range list {
			if strings.TrimSpace(item) == "" {
				return Rule{}, fmt.Errorf("invalid correlation %s: empty matcher entry not allowed", origin)
			}
		}
	}
	if r.Kind == "shared_entity_multi_skill" && r.MinSkills < 2 {
		r.MinSkills = 2
	}
	return r, nil
}

// LoadWithOverlay loads embedded correlation rules and overlays custom YAML rules from overlayDir.
func LoadWithOverlay(embedded embed.FS, embDir, overlayDir string) ([]Rule, error) {
	byID := map[string]Rule{}
	loadDir := func(fsys fs.FS, dir string) error {
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml")) {
				continue
			}
			p := e.Name()
			if dir != "." {
				p = dir + "/" + e.Name()
			}
			raw, err := fs.ReadFile(fsys, p)
			if err != nil {
				return err
			}
			r, err := ParseRule(raw, p)
			if err != nil {
				return err
			}
			byID[r.ID] = r
		}
		return nil
	}
	if err := loadDir(embedded, embDir); err != nil {
		return nil, err
	}
	if overlayDir != "" {
		if fi, err := os.Stat(overlayDir); err == nil && fi.IsDir() {
			if err := loadDir(os.DirFS(overlayDir), "."); err != nil {
				return nil, err
			}
		}
	}
	out := make([]Rule, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Evaluate runs all correlation rules deterministically over snap and emits anchored CORR-* facts.
// Every emitted fact cites a real contributing fact's source_path and 64-hex evidence_sha256.
func Evaluate(snap store.Snapshot, rules []Rule, hypID *int64) store.GraphDelta {
	var delta store.GraphDelta
	nodeByID := map[int64]store.Node{}
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
	}

	// Exclude prior correlation facts so re-running correlate is strictly idempotent.
	var baseFacts []store.Fact
	for _, f := range snap.Facts {
		if f.SkillID == "correlate" || strings.HasPrefix(strings.ToUpper(f.RuleID), "CORR-") {
			continue
		}
		baseFacts = append(baseFacts, f)
	}

	for _, r := range rules {
		switch r.Kind {
		case "shared_entity_multi_skill":
			delta.Facts = append(delta.Facts, evalSharedEntity(r, baseFacts, nodeByID, hypID)...)
		case "shared_entity_rule_pair":
			delta.Facts = append(delta.Facts, evalSharedEntityRulePair(r, baseFacts, nodeByID, hypID)...)
		case "fact_match":
			delta.Facts = append(delta.Facts, evalFactMatch(r, baseFacts, nodeByID, hypID)...)
		case "co_occurrence":
			delta.Facts = append(delta.Facts, evalCoOccurrence(r, baseFacts, nodeByID, hypID)...)
		case "text_hits_network_entity":
			delta.Facts = append(delta.Facts, evalTextHitsNetwork(r, baseFacts, snap.Nodes, nodeByID, hypID)...)
		}
	}
	return delta
}

// RecomputeSnapshotFacts drops any existing CORR-* facts from snap, evaluates rules
// strictly over surviving base facts, skips any rule ID in skipRules, and refreshes
// snap.Summary fact counts so policy waivers never leave orphaned correlation chains.
func RecomputeSnapshotFacts(snap store.Snapshot, rules []Rule, skipRules map[string]bool) store.Snapshot {
	nodeIDByKey := make(map[string]int64, len(snap.Nodes))
	for _, n := range snap.Nodes {
		nodeIDByKey[n.Kind+"\x00"+n.Key] = n.ID
	}
	baseFacts := make([]store.Fact, 0, len(snap.Facts))
	var nextID int64 = 1
	for _, f := range snap.Facts {
		if f.SkillID == "correlate" || strings.HasPrefix(strings.ToUpper(f.RuleID), "CORR-") {
			continue
		}
		if f.ID >= nextID {
			nextID = f.ID + 1
		}
		baseFacts = append(baseFacts, f)
	}
	clean := snap
	clean.Facts = baseFacts
	delta := Evaluate(clean, rules, nil)
	for _, fi := range delta.Facts {
		if skipRules[strings.ToUpper(strings.TrimSpace(fi.RuleID))] {
			continue
		}
		links := make([]int64, 0, len(fi.Links))
		seen := make(map[int64]bool, len(fi.Links))
		for _, lr := range fi.Links {
			if nid, ok := nodeIDByKey[lr.Kind+"\x00"+lr.Key]; ok && !seen[nid] {
				seen[nid] = true
				links = append(links, nid)
			}
		}
		clean.Facts = append(clean.Facts, store.Fact{
			ID:             nextID,
			CaseID:         snap.Summary.Case.ID,
			SkillID:        "correlate",
			HypothesisID:   fi.HypothesisID,
			RuleID:         fi.RuleID,
			Severity:       fi.Severity,
			Title:          fi.Title,
			Detail:         fi.Detail,
			SourcePath:     fi.SourcePath,
			EvidenceSHA256: fi.EvidenceSHA256,
			AnchorRef:      fi.AnchorRef,
			ObservedAt:     fi.ObservedAt,
			LinkedNodeIDs:  links,
		})
		nextID++
	}
	clean.Summary.FactCount = len(clean.Facts)
	sevCounts := map[string]int{}
	for _, f := range clean.Facts {
		sevCounts[strings.ToUpper(f.Severity)]++
	}
	clean.Summary.FactsBySev = sevCounts
	return clean
}

func evalSharedEntity(r Rule, facts []store.Fact, nodeByID map[int64]store.Node, hypID *int64) []store.FactInput {
	type bucket struct {
		node   store.Node
		skills map[string]bool
		facts  []store.Fact
	}
	byNode := map[int64]*bucket{}
	for _, f := range facts {
		for _, nid := range f.LinkedNodeIDs {
			n, ok := nodeByID[nid]
			if !ok || n.Kind != r.EntityKind {
				continue
			}
			b := byNode[nid]
			if b == nil {
				b = &bucket{node: n, skills: map[string]bool{}}
				byNode[nid] = b
			}
			b.skills[f.SkillID] = true
			b.facts = append(b.facts, f)
		}
	}
	var out []store.FactInput
	var nids []int64
	for nid := range byNode {
		nids = append(nids, nid)
	}
	sort.Slice(nids, func(i, j int) bool { return nids[i] < nids[j] })
	for _, nid := range nids {
		b := byNode[nid]
		if len(b.skills) < r.MinSkills {
			continue
		}
		var skillList []string
		for sk := range b.skills {
			skillList = append(skillList, sk)
		}
		sort.Strings(skillList)
		sort.Slice(b.facts, func(i, j int) bool { return b.facts[i].ID < b.facts[j].ID })
		primary := b.facts[0]
		links := []store.NodeRef{{Kind: b.node.Kind, Key: b.node.Key, Role: "shared_entity"}}
		links = append(links, collectUniqueNodeRefs(b.facts, nodeByID)...)
		out = append(out, store.FactInput{
			HypothesisID:   hypID,
			RuleID:         r.ID,
			Severity:       r.Severity,
			Title:          fmt.Sprintf("%s (%s:%s)", r.Title, b.node.Kind, b.node.Key),
			Detail:         fmt.Sprintf("%s | collectors=%s | facts=%s", r.Description, strings.Join(skillList, ","), joinFactSigs(b.facts)),
			SourcePath:     primary.SourcePath,
			EvidenceSHA256: primary.EvidenceSHA256,
			AnchorRef:      fmt.Sprintf("corr:%s:entity=%s:%s:facts=[%s]", r.ID, b.node.Kind, b.node.Key, joinFactSigs(b.facts)),
			Links:          dedupNodeRefs(links),
		})
	}
	return out
}

func evalSharedEntityRulePair(r Rule, facts []store.Fact, nodeByID map[int64]store.Node, hypID *int64) []store.FactInput {
	type bucket struct {
		node store.Node
		prim []store.Fact
		sec  []store.Fact
	}
	byNode := map[int64]*bucket{}
	for _, f := range facts {
		isPrim := hasAnyPrefixFold(f.RuleID, r.PrimaryRulePrefixes)
		isSec := hasAnyPrefixFold(f.RuleID, r.SecondaryRulePrefixes)
		if !isPrim && !isSec {
			continue
		}
		for _, nid := range f.LinkedNodeIDs {
			n, ok := nodeByID[nid]
			if !ok || n.Kind != r.EntityKind {
				continue
			}
			b := byNode[nid]
			if b == nil {
				b = &bucket{node: n}
				byNode[nid] = b
			}
			if isPrim {
				b.prim = append(b.prim, f)
			}
			if isSec {
				b.sec = append(b.sec, f)
			}
		}
	}
	var out []store.FactInput
	var nids []int64
	for nid := range byNode {
		nids = append(nids, nid)
	}
	sort.Slice(nids, func(i, j int) bool { return nids[i] < nids[j] })
	for _, nid := range nids {
		b := byNode[nid]
		if len(b.prim) == 0 || len(b.sec) == 0 {
			continue
		}
		if len(b.prim) == 1 && len(b.sec) == 1 && b.prim[0].ID == b.sec[0].ID {
			continue
		}
		all := append(append([]store.Fact{}, b.prim...), b.sec...)
		sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
		primary := b.prim[0]
		out = append(out, store.FactInput{
			HypothesisID:   hypID,
			RuleID:         r.ID,
			Severity:       r.Severity,
			Title:          fmt.Sprintf("%s (%s)", r.Title, b.node.Label),
			Detail:         fmt.Sprintf("%s | entity=%s:%s | primary=[%s] secondary=[%s]", r.Description, b.node.Kind, b.node.Key, joinFactSigs(b.prim), joinFactSigs(b.sec)),
			SourcePath:     primary.SourcePath,
			EvidenceSHA256: primary.EvidenceSHA256,
			AnchorRef:      fmt.Sprintf("corr:%s:entity=%s:%s:facts=[%s]", r.ID, b.node.Kind, b.node.Key, joinFactSigs(all)),
			Links:          dedupNodeRefs(collectUniqueNodeRefs(all, nodeByID)),
		})
	}
	return out
}

func evalFactMatch(r Rule, facts []store.Fact, nodeByID map[int64]store.Node, hypID *int64) []store.FactInput {
	var out []store.FactInput
	for _, f := range facts {
		if r.RulePrefix != "" && !strings.HasPrefix(strings.ToUpper(f.RuleID), strings.ToUpper(r.RulePrefix)) {
			continue
		}
		if len(r.DetailContainsAny) > 0 && !containsAnyFold(f.Title+" "+f.Detail+" "+f.AnchorRef, r.DetailContainsAny) {
			continue
		}
		links := collectUniqueNodeRefs([]store.Fact{f}, nodeByID)
		sig := factSig(f)
		out = append(out, store.FactInput{
			HypothesisID:   hypID,
			RuleID:         r.ID,
			Severity:       r.Severity,
			Title:          fmt.Sprintf("%s (%s)", r.Title, f.RuleID),
			Detail:         fmt.Sprintf("%s | fact=%s | %s", r.Description, sig, f.Detail),
			SourcePath:     f.SourcePath,
			EvidenceSHA256: f.EvidenceSHA256,
			AnchorRef:      fmt.Sprintf("corr:%s:fact=%s", r.ID, sig),
			ObservedAt:     f.ObservedAt,
			Links:          dedupNodeRefs(links),
		})
	}
	return out
}

func evalCoOccurrence(r Rule, facts []store.Fact, nodeByID map[int64]store.Node, hypID *int64) []store.FactInput {
	var prim, sec []store.Fact
	for _, f := range facts {
		if hasAnyPrefixFold(f.RuleID, r.PrimaryRulePrefixes) {
			prim = append(prim, f)
		}
		if hasAnyPrefixFold(f.RuleID, r.SecondaryRulePrefixes) {
			if len(r.SecondaryContainsAny) == 0 || containsAnyFold(f.Title+" "+f.Detail, r.SecondaryContainsAny) {
				sec = append(sec, f)
			}
		}
	}
	if len(prim) == 0 || len(sec) == 0 {
		return nil
	}
	if len(prim) == 1 && len(sec) == 1 && prim[0].ID == sec[0].ID {
		return nil
	}
	all := append(append([]store.Fact{}, prim...), sec...)
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	primary := prim[0]
	return []store.FactInput{{
		HypothesisID:   hypID,
		RuleID:         r.ID,
		Severity:       r.Severity,
		Title:          r.Title,
		Detail:         fmt.Sprintf("%s | primary=%d (%s) secondary=%d (%s)", r.Description, len(prim), joinFactSigs(prim), len(sec), joinFactSigs(sec)),
		SourcePath:     primary.SourcePath,
		EvidenceSHA256: primary.EvidenceSHA256,
		AnchorRef:      fmt.Sprintf("corr:%s:facts=[%s]", r.ID, joinFactSigs(all)),
		Links:          dedupNodeRefs(collectUniqueNodeRefs(all, nodeByID)),
	}}
}

func evalTextHitsNetwork(r Rule, facts []store.Fact, nodes []store.Node, nodeByID map[int64]store.Node, hypID *int64) []store.FactInput {
	allowSkill := map[string]bool{}
	for _, s := range r.SourceSkills {
		allowSkill[strings.ToLower(s)] = true
	}
	allowKind := map[string]bool{}
	for _, k := range r.NetworkKinds {
		allowKind[strings.ToLower(k)] = true
	}
	var netNodes []store.Node
	for _, n := range nodes {
		if allowKind[strings.ToLower(n.Kind)] && len(n.Key) >= 4 {
			netNodes = append(netNodes, n)
		}
	}
	var out []store.FactInput
	seen := map[string]bool{}
	for _, f := range facts {
		if len(allowSkill) > 0 && !allowSkill[strings.ToLower(f.SkillID)] {
			continue
		}
		hay := strings.ToLower(f.Title + " " + f.Detail)
		for _, nn := range netNodes {
			needle := strings.ToLower(nn.Key)
			if !containsNetworkNeedle(hay, needle, strings.ToLower(nn.Kind)) {
				continue
			}
			key := fmt.Sprintf("%d:%d", f.ID, nn.ID)
			if seen[key] {
				continue
			}
			seen[key] = true
			sig := factSig(f)
			links := append(collectUniqueNodeRefs([]store.Fact{f}, nodeByID), store.NodeRef{Kind: nn.Kind, Key: nn.Key, Role: "network_observable"})
			out = append(out, store.FactInput{
				HypothesisID:   hypID,
				RuleID:         r.ID,
				Severity:       r.Severity,
				Title:          fmt.Sprintf("%s (%s)", r.Title, nn.Key),
				Detail:         fmt.Sprintf("%s | fact=%s (%s) matched %s:%s", r.Description, sig, f.SkillID, nn.Kind, nn.Key),
				SourcePath:     f.SourcePath,
				EvidenceSHA256: f.EvidenceSHA256,
				AnchorRef:      fmt.Sprintf("corr:%s:fact=%s:%s=%s", r.ID, sig, nn.Kind, nn.Key),
				ObservedAt:     f.ObservedAt,
				Links:          dedupNodeRefs(links),
			})
		}
	}
	return out
}

func containsAnyFold(hay string, needles []string) bool {
	lh := strings.ToLower(hay)
	for _, n := range needles {
		if strings.Contains(lh, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// containsNetworkNeedle matches domain/IP observables on token boundaries so
// "1.2.3.4" never matches "11.2.3.40" and "beacon.example" never matches "evilbeacon.example".
func containsNetworkNeedle(hay, needle, kind string) bool {
	if needle == "" {
		return false
	}
	isDomainWord := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-'
	}
	isIPWord := func(b byte) bool {
		if strings.ContainsRune(needle, ':') {
			return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || b == ':'
		}
		return (b >= '0' && b <= '9') || b == '.'
	}
	start := 0
	for {
		idx := strings.Index(hay[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(needle)
		leftOK := true
		rightOK := true
		if kind == "ip" {
			if pos > 0 && isIPWord(hay[pos-1]) {
				leftOK = false
			}
			if end < len(hay) && isIPWord(hay[end]) {
				rightOK = false
			}
		} else {
			if pos > 0 && isDomainWord(hay[pos-1]) {
				leftOK = false
			}
			if end < len(hay) && (isDomainWord(hay[end]) || (hay[end] == '.' && end+1 < len(hay) && isDomainWord(hay[end+1]))) {
				rightOK = false
			}
		}
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func hasAnyPrefixFold(s string, prefixes []string) bool {
	us := strings.ToUpper(s)
	for _, p := range prefixes {
		if strings.HasPrefix(us, strings.ToUpper(p)) {
			return true
		}
	}
	return false
}

// factSig returns a stable, content-derived 10-hex identifier independent of SQLite row IDs.
func factSig(f store.Fact) string {
	sum := sha256.Sum256([]byte(f.RuleID + "\x00" + f.SourcePath + "\x00" + f.AnchorRef))
	return hex.EncodeToString(sum[:5])
}

func joinFactSigs(facts []store.Fact) string {
	const maxIDs = 8
	sigs := make([]string, 0, len(facts))
	seen := map[string]bool{}
	for _, f := range facts {
		sg := factSig(f)
		if !seen[sg] {
			seen[sg] = true
			sigs = append(sigs, sg)
		}
	}
	sort.Strings(sigs)
	if len(sigs) > maxIDs {
		extra := len(sigs) - maxIDs
		sigs = append(sigs[:maxIDs], fmt.Sprintf("+%d", extra))
	}
	return strings.Join(sigs, ",")
}

func collectUniqueNodeRefs(facts []store.Fact, nodeByID map[int64]store.Node) []store.NodeRef {
	var refs []store.NodeRef
	for _, f := range facts {
		for _, nid := range f.LinkedNodeIDs {
			if n, ok := nodeByID[nid]; ok {
				refs = append(refs, store.NodeRef{Kind: n.Kind, Key: n.Key, Role: "correlated"})
			}
		}
	}
	return refs
}

func dedupNodeRefs(in []store.NodeRef) []store.NodeRef {
	seen := map[string]bool{}
	var out []store.NodeRef
	for _, r := range in {
		k := r.Kind + "\x00" + r.Key
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}
