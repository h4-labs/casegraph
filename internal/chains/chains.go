package chains

import (
	"fmt"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/store"
)

// Chain represents one connected multi-fact attack/exposure chain derived strictly
// from physical shared observables and directed edges (never gluing unrelated
// subsystems together via case-wide co-occurrence rules).
type Chain struct {
	ID             string             `json:"id"`
	Title          string             `json:"title"`
	Severity       string             `json:"severity"`
	Score          int                `json:"score"`
	ScoreBreakdown string             `json:"score_breakdown,omitempty"`
	Collectors     []string           `json:"collectors"`
	Facts          []store.Fact       `json:"facts"`
	Nodes          []store.Node       `json:"nodes"`
	Edges          []store.Edge       `json:"edges"`
	Techniques     []attack.Technique `json:"techniques"`
	Correlated     bool               `json:"correlated"`
	Summary        string             `json:"summary"`
	PathSteps      []string           `json:"path_steps"`
}

// ChokePoint identifies a single shared observable whose remediation disconnects
// the largest amount of high/critical risk across collectors, chains, and graph bridges.
type ChokePoint struct {
	NodeID       int64    `json:"node_id"`
	Kind         string   `json:"kind"`
	Key          string   `json:"key"`
	Label        string   `json:"label"`
	FactCount    int      `json:"fact_count"`
	ChainCount   int      `json:"chain_count"`
	BridgeScore  int      `json:"bridge_score"`
	Collectors   []string `json:"collectors"`
	RiskScore    int      `json:"risk_score"`
	Action       string   `json:"action"`
	Disconnected int      `json:"disconnected_high_crit"`
}

// Report aggregates noise-collapse metrics, ranked chains, and remediation choke points.
type Report struct {
	RawFactCount       int          `json:"raw_fact_count"`
	ActionableFacts    int          `json:"actionable_facts"`
	ChainCount         int          `json:"chain_count"`
	CorrelatedChains   int          `json:"correlated_chains"`
	MaxChainSeverity   string       `json:"max_chain_severity"`
	CompressionPercent int          `json:"compression_percent"`
	Chains             []Chain      `json:"chains"`
	ChokePoints        []ChokePoint `json:"choke_points"`
}

// Broad case-wide co-occurrence rules annotate risk without transitively fusing
// separate attack domains (e.g. CI workflows vs. network C2 vs. npm CVEs).
var nonBridgingCorrs = map[string]bool{
	"CORR-003": true,
	"CORR-004": true,
	"CORR-006": true,
}

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func sevWeight(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 40
	case "HIGH":
		return 22
	case "MEDIUM":
		return 10
	case "LOW":
		return 4
	default:
		return 1
	}
}

// Analyze collapses individual facts into semantically distinct connected attack chains
// and computes bridge-weighted choke-point remediation priorities.
func Analyze(snap store.Snapshot) Report {
	rep := Report{
		RawFactCount:     len(snap.Facts),
		MaxChainSeverity: "INFO",
		Chains:           []Chain{},
		ChokePoints:      []ChokePoint{},
	}
	if len(snap.Facts) == 0 {
		return rep
	}

	nodeByID := map[int64]store.Node{}
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
	}

	// Partition base actionable facts vs broad non-bridging co-occurrence annotations.
	var actionable []store.Fact
	var annotations []store.Fact
	for _, f := range snap.Facts {
		if sevRank(f.Severity) < 1 {
			continue
		}
		if nonBridgingCorrs[strings.ToUpper(f.RuleID)] {
			annotations = append(annotations, f)
			continue
		}
		actionable = append(actionable, f)
	}
	rep.ActionableFacts = len(actionable) + len(annotations)
	if len(actionable) == 0 && len(annotations) == 0 {
		return rep
	}
	if len(actionable) == 0 {
		actionable = annotations
		annotations = nil
	}

	// Union-find over actionable facts joined ONLY by shared physical observables
	// or explicit 1-hop entity edges (excluding non-bridging co-occurrence facts).
	parent := make([]int, len(actionable))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}

	nodeToFacts := map[int64][]int{}
	for i, f := range actionable {
		for _, nid := range f.LinkedNodeIDs {
			// Skip generic event IDs so unrelated records cannot accidentally bridge.
			if n, ok := nodeByID[nid]; ok && n.Kind == "event" {
				continue
			}
			nodeToFacts[nid] = append(nodeToFacts[nid], i)
		}
	}
	for _, idxs := range nodeToFacts {
		for i := 1; i < len(idxs); i++ {
			union(idxs[0], idxs[i])
		}
	}
	for _, ed := range snap.Edges {
		srcFacts := nodeToFacts[ed.SrcNodeID]
		dstFacts := nodeToFacts[ed.DstNodeID]
		if len(srcFacts) > 0 && len(dstFacts) > 0 {
			union(srcFacts[0], dstFacts[0])
		}
	}

	groups := map[int][]store.Fact{}
	for i, f := range actionable {
		r := find(i)
		groups[r] = append(groups[r], f)
	}

	built := make([]Chain, 0, len(groups))
	nodeToChains := map[int64]map[int]bool{}
	for _, facts := range groups {
		sort.Slice(facts, func(i, j int) bool {
			if sevRank(facts[i].Severity) != sevRank(facts[j].Severity) {
				return sevRank(facts[i].Severity) > sevRank(facts[j].Severity)
			}
			return facts[i].ID < facts[j].ID
		})

		nodeSet := map[int64]bool{}
		collSet := map[string]bool{}
		techMap := map[string]attack.Technique{}
		corrRules := map[string]bool{}
		maxSev := "LOW"
		baseScore := 0
		corrBonus := 0
		correlated := false
		for _, f := range facts {
			if sevRank(f.Severity) > sevRank(maxSev) {
				maxSev = strings.ToUpper(f.Severity)
			}
			baseScore += sevWeight(f.Severity)
			if strings.HasPrefix(f.RuleID, "CORR-") || f.SkillID == "correlate" {
				correlated = true
				corrBonus += 15
				corrRules[f.RuleID] = true
			} else if f.SkillID != "" {
				collSet[f.SkillID] = true
			}
			for _, nid := range f.LinkedNodeIDs {
				nodeSet[nid] = true
			}
			for _, t := range attack.MapFact(f.RuleID, f.Title, f.Detail) {
				techMap[t.ID] = t
			}
		}

		// Attach matching non-bridging co-occurrence annotations as risk amplifiers (no merge).
		allFacts := append([]store.Fact{}, facts...)
		for _, ann := range annotations {
			touches := false
			for _, nid := range ann.LinkedNodeIDs {
				if nodeSet[nid] {
					touches = true
					break
				}
			}
			if !touches {
				continue
			}
			allFacts = append(allFacts, ann)
			correlated = true
			corrBonus += 10
			corrRules[ann.RuleID] = true
			if sevRank(ann.Severity) > sevRank(maxSev) {
				maxSev = strings.ToUpper(ann.Severity)
			}
			for _, t := range attack.MapFact(ann.RuleID, ann.Title, ann.Detail) {
				techMap[t.ID] = t
			}
		}

		multiBonus := 0
		if len(collSet) >= 2 {
			correlated = true
			multiBonus = (len(collSet) - 1) * 20
		}

		// Pull directly adjacent INFO facts as supporting context.
		for _, f := range snap.Facts {
			if sevRank(f.Severity) > 0 {
				continue
			}
			touches := false
			for _, nid := range f.LinkedNodeIDs {
				if nodeSet[nid] {
					touches = true
					break
				}
			}
			if touches {
				allFacts = append(allFacts, f)
				if f.SkillID != "" {
					collSet[f.SkillID] = true
				}
			}
		}

		var nodes []store.Node
		for nid := range nodeSet {
			if n, ok := nodeByID[nid]; ok {
				nodes = append(nodes, n)
			}
		}
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Kind != nodes[j].Kind {
				return nodes[i].Kind < nodes[j].Kind
			}
			return nodes[i].Key < nodes[j].Key
		})

		var edges []store.Edge
		for _, ed := range snap.Edges {
			if nodeSet[ed.SrcNodeID] && nodeSet[ed.DstNodeID] {
				edges = append(edges, ed)
			}
		}

		var colls []string
		for c := range collSet {
			colls = append(colls, c)
		}
		sort.Strings(colls)

		var techs []attack.Technique
		for _, t := range techMap {
			techs = append(techs, t)
		}
		sort.Slice(techs, func(i, j int) bool { return techs[i].ID < techs[j].ID })

		score := baseScore + multiBonus + corrBonus
		var crList []string
		for cr := range corrRules {
			crList = append(crList, cr)
		}
		sort.Strings(crList)
		breakdown := fmt.Sprintf("facts=%d + multi_collector=%d + corr=%d", baseScore, multiBonus, corrBonus)
		if len(crList) > 0 {
			breakdown += " (" + strings.Join(crList, ",") + ")"
		}

		steps := buildPathSteps(nodes, edges, facts)
		title := facts[0].Title
		if len(nodes) > 0 && correlated {
			title = fmt.Sprintf("%s chain (%s)", strings.ToUpper(maxSev), buildChainHeadline(nodes))
		}
		built = append(built, Chain{
			Title:          title,
			Severity:       maxSev,
			Score:          score,
			ScoreBreakdown: breakdown,
			Collectors:     colls,
			Facts:          allFacts,
			Nodes:          nodes,
			Edges:          edges,
			Techniques:     techs,
			Correlated:     correlated,
			Summary:        fmt.Sprintf("%d fact(s) across %d collector(s), %d observable(s), %d ATT&CK tag(s)", len(allFacts), len(colls), len(nodes), len(techs)),
			PathSteps:      steps,
		})
	}

	sort.Slice(built, func(i, j int) bool {
		if built[i].Score != built[j].Score {
			return built[i].Score > built[j].Score
		}
		return built[i].Title < built[j].Title
	})
	for i := range built {
		built[i].ID = fmt.Sprintf("CHAIN-%02d", i+1)
		if built[i].Correlated {
			rep.CorrelatedChains++
		}
		if sevRank(built[i].Severity) > sevRank(rep.MaxChainSeverity) {
			rep.MaxChainSeverity = built[i].Severity
		}
		for _, n := range built[i].Nodes {
			if nodeToChains[n.ID] == nil {
				nodeToChains[n.ID] = map[int]bool{}
			}
			nodeToChains[n.ID][i] = true
		}
	}
	rep.Chains = built
	rep.ChainCount = len(built)
	if rep.RawFactCount > 0 && rep.ChainCount < rep.RawFactCount {
		rep.CompressionPercent = ((rep.RawFactCount - rep.ChainCount) * 100) / rep.RawFactCount
	}

	// Compute bridge centrality (how many distinct neighbors/pairs each node bridges) across chains.
	deg := map[int64]map[int64]bool{}
	addAdj := func(a, b int64) {
		if a == b {
			return
		}
		if deg[a] == nil {
			deg[a] = map[int64]bool{}
		}
		if deg[b] == nil {
			deg[b] = map[int64]bool{}
		}
		deg[a][b] = true
		deg[b][a] = true
	}
	for _, ed := range snap.Edges {
		addAdj(ed.SrcNodeID, ed.DstNodeID)
	}
	for _, f := range actionable {
		for i := 0; i < len(f.LinkedNodeIDs); i++ {
			for j := i + 1; j < len(f.LinkedNodeIDs); j++ {
				addAdj(f.LinkedNodeIDs[i], f.LinkedNodeIDs[j])
			}
		}
	}

	type cpAgg struct {
		node     store.Node
		facts    int
		highCrit int
		score    int
		colls    map[string]bool
	}
	aggs := map[int64]*cpAgg{}
	for _, f := range append(append([]store.Fact{}, actionable...), annotations...) {
		for _, nid := range f.LinkedNodeIDs {
			n, ok := nodeByID[nid]
			if !ok || n.Kind == "event" {
				continue
			}
			a := aggs[nid]
			if a == nil {
				a = &cpAgg{node: n, colls: map[string]bool{}}
				aggs[nid] = a
			}
			a.facts++
			if sevRank(f.Severity) >= 3 {
				a.highCrit++
			}
			a.score += sevWeight(f.Severity)
			if f.SkillID != "" && f.SkillID != "correlate" {
				a.colls[f.SkillID] = true
			}
		}
	}
	var cps []ChokePoint
	for nid, a := range aggs {
		if a.facts < 2 && len(a.colls) < 2 {
			continue
		}
		var colls []string
		for c := range a.colls {
			colls = append(colls, c)
		}
		sort.Strings(colls)
		bridge := len(deg[nid])
		cps = append(cps, ChokePoint{
			NodeID:       nid,
			Kind:         a.node.Kind,
			Key:          a.node.Key,
			Label:        a.node.Label,
			FactCount:    a.facts,
			ChainCount:   len(nodeToChains[nid]),
			BridgeScore:  bridge,
			Collectors:   colls,
			RiskScore:    a.score + (len(colls) * 20) + (bridge * 8),
			Action:       remediationAction(a.node.Kind),
			Disconnected: a.highCrit,
		})
	}
	sort.Slice(cps, func(i, j int) bool {
		if cps[i].RiskScore != cps[j].RiskScore {
			return cps[i].RiskScore > cps[j].RiskScore
		}
		return cps[i].Key < cps[j].Key
	})
	if len(cps) > 10 {
		cps = cps[:10]
	}
	rep.ChokePoints = cps
	return rep
}

func buildChainHeadline(nodes []store.Node) string {
	var parts []string
	seen := map[string]bool{}
	for _, n := range nodes {
		if len(parts) >= 3 {
			break
		}
		switch n.Kind {
		case "cve", "secret_fp", "package", "domain", "electron_app", "workflow":
			if seen[n.Kind] {
				continue
			}
			seen[n.Kind] = true
			parts = append(parts, n.Kind+":"+n.Label)
		}
	}
	if len(parts) == 0 && len(nodes) > 0 {
		parts = append(parts, nodes[0].Kind+":"+nodes[0].Label)
	}
	return strings.Join(parts, " -> ")
}

func buildPathSteps(nodes []store.Node, edges []store.Edge, facts []store.Fact) []string {
	order := map[string]int{
		"cve": 0, "package": 1, "workflow": 2, "electron_app": 2,
		"file": 3, "secret_fp": 4, "process": 5, "hash": 6,
		"domain": 7, "ip": 8, "user": 9, "host": 10, "event": 11,
	}
	// Prefer nodes with higher degree in chain edges so SVG path shows the real spine.
	edgeDeg := map[int64]int{}
	for _, e := range edges {
		edgeDeg[e.SrcNodeID]++
		edgeDeg[e.DstNodeID]++
	}
	sorted := append([]store.Node{}, nodes...)
	sort.Slice(sorted, func(i, j int) bool {
		oi, okI := order[sorted[i].Kind]
		if !okI {
			oi = 20
		}
		oj, okJ := order[sorted[j].Kind]
		if !okJ {
			oj = 20
		}
		if oi != oj {
			return oi < oj
		}
		if edgeDeg[sorted[i].ID] != edgeDeg[sorted[j].ID] {
			return edgeDeg[sorted[i].ID] > edgeDeg[sorted[j].ID]
		}
		return sorted[i].Label < sorted[j].Label
	})
	var steps []string
	seenLabel := map[string]bool{}
	for _, n := range sorted {
		if len(steps) >= 7 {
			break
		}
		// Avoid showing both workflow:ci.yml and file:ci.yml when identical basename exists.
		lbl := n.Label
		if strings.Contains(lbl, "/") && (n.Kind == "file" || n.Kind == "workflow") {
			parts := strings.Split(lbl, "/")
			lbl = parts[len(parts)-1]
		}
		if seenLabel[lbl] && n.Kind == "file" {
			continue
		}
		seenLabel[lbl] = true
		steps = append(steps, n.Kind+":"+n.Label)
	}
	if len(steps) == 0 && len(facts) > 0 {
		steps = append(steps, facts[0].RuleID)
	}
	return steps
}

func remediationAction(kind string) string {
	switch kind {
	case "secret_fp":
		return "Rotate and revoke credential; purge history & VACUUM agent SQLite stores."
	case "package", "cve":
		return "Upgrade or patch dependency and regenerate SBOM + CI checks."
	case "workflow":
		return "Harden GitHub Actions workflow (avoid untrusted interpolation, pin SHA, drop persist-credentials)."
	case "domain", "ip":
		return "Block/sinkhole egress observable and hunt historical DNS/TLS/conn logs."
	case "hash":
		return "Quarantine matching binary across endpoints and search SIEM/EDR by SHA-256."
	case "electron_app":
		return "Disable RunAsNode/NODE_OPTIONS fuses, enable ASAR integrity + OnlyLoadAppFromAsar, upgrade Electron."
	case "file":
		return "Remediate vulnerability and rotate any secret referencing this file."
	default:
		return "Review linked evidence anchors and isolate affected resource."
	}
}
