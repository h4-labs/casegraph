package trace

import (
	"fmt"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/store"
)

// Result contains the BFS blast-radius subgraph and deterministic hunt queries.
type Result struct {
	Seeds       []store.Node       `json:"seeds"`
	Depth       int                `json:"depth"`
	Nodes       []HopNode          `json:"nodes"`
	Edges       []store.Edge       `json:"edges"`
	Facts       []store.Fact       `json:"facts"`
	Techniques  []attack.Technique `json:"techniques"`
	HuntQueries HuntQueries        `json:"hunt_queries"`
}

// HopNode pairs an entity node with its minimum hop distance from any seed node.
type HopNode struct {
	Node store.Node `json:"node"`
	Hop  int        `json:"hop"`
}

// HuntQueries holds ready-to-run defensive queries derived strictly from verified observables.
type HuntQueries struct {
	SPL  []string `json:"spl,omitempty"`
	KQL  []string `json:"kql,omitempty"`
	Zeek []string `json:"zeek,omitempty"`
}

// Build traverses entity edges and fact co-occurrences up to maxDepth hops from
// every node matching query (exact "kind:key" or case-insensitive substring).
func Build(snap store.Snapshot, query string, maxDepth int) Result {
	if maxDepth < 0 {
		maxDepth = 0
	}
	if maxDepth > 6 {
		maxDepth = 6
	}
	q := strings.ToLower(strings.TrimSpace(query))
	nodeByID := map[int64]store.Node{}
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
	}

	var seeds []store.Node
	dist := map[int64]int{}
	queue := []int64{}
	for _, n := range snap.Nodes {
		full := strings.ToLower(n.Kind + ":" + n.Key)
		fullLabel := strings.ToLower(n.Kind + ":" + n.Label)
		if q == "" || full == q || fullLabel == q || strings.Contains(full, q) || strings.Contains(strings.ToLower(n.Label), q) {
			seeds = append(seeds, n)
			dist[n.ID] = 0
			queue = append(queue, n.ID)
		}
	}

	// Build undirected adjacency list from explicit edges + fact co-occurrence.
	adj := map[int64]map[int64]bool{}
	connect := func(a, b int64) {
		if a == b {
			return
		}
		if adj[a] == nil {
			adj[a] = map[int64]bool{}
		}
		if adj[b] == nil {
			adj[b] = map[int64]bool{}
		}
		adj[a][b] = true
		adj[b][a] = true
	}
	for _, ed := range snap.Edges {
		connect(ed.SrcNodeID, ed.DstNodeID)
	}
	for _, f := range snap.Facts {
		for i := 0; i < len(f.LinkedNodeIDs); i++ {
			for j := i + 1; j < len(f.LinkedNodeIDs); j++ {
				connect(f.LinkedNodeIDs[i], f.LinkedNodeIDs[j])
			}
		}
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		d := dist[cur]
		if d >= maxDepth {
			continue
		}
		for nb := range adj[cur] {
			if _, seen := dist[nb]; !seen {
				dist[nb] = d + 1
				queue = append(queue, nb)
			}
		}
	}

	var hopNodes []HopNode
	for nid, hop := range dist {
		if n, ok := nodeByID[nid]; ok {
			hopNodes = append(hopNodes, HopNode{Node: n, Hop: hop})
		}
	}
	sort.Slice(hopNodes, func(i, j int) bool {
		if hopNodes[i].Hop != hopNodes[j].Hop {
			return hopNodes[i].Hop < hopNodes[j].Hop
		}
		if hopNodes[i].Node.Kind != hopNodes[j].Node.Kind {
			return hopNodes[i].Node.Kind < hopNodes[j].Node.Kind
		}
		return hopNodes[i].Node.Key < hopNodes[j].Node.Key
	})

	var edges []store.Edge
	for _, ed := range snap.Edges {
		_, okS := dist[ed.SrcNodeID]
		_, okD := dist[ed.DstNodeID]
		if okS && okD {
			edges = append(edges, ed)
		}
	}

	var facts []store.Fact
	techSeen := map[string]bool{}
	var techs []attack.Technique
	for _, f := range snap.Facts {
		hit := false
		for _, nid := range f.LinkedNodeIDs {
			if _, ok := dist[nid]; ok {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		facts = append(facts, f)
		for _, t := range attack.MapFact(f.RuleID, f.Title, f.Detail) {
			if !techSeen[t.ID] {
				techSeen[t.ID] = true
				techs = append(techs, t)
			}
		}
	}
	sort.Slice(techs, func(i, j int) bool { return techs[i].ID < techs[j].ID })

	return Result{
		Seeds:       seeds,
		Depth:       maxDepth,
		Nodes:       hopNodes,
		Edges:       edges,
		Facts:       facts,
		Techniques:  techs,
		HuntQueries: buildHuntQueries(hopNodes),
	}
}

func buildHuntQueries(nodes []HopNode) HuntQueries {
	var hashes, domains, ips []string
	seen := map[string]bool{}
	add := func(dst *[]string, v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] && len(*dst) < 12 {
			seen[v] = true
			*dst = append(*dst, v)
		}
	}
	for _, hn := range nodes {
		switch hn.Node.Kind {
		case "hash":
			add(&hashes, strings.ToLower(hn.Node.Key))
		case "domain":
			add(&domains, strings.ToLower(hn.Node.Key))
		case "ip":
			add(&ips, hn.Node.Key)
		}
	}

	var hq HuntQueries
	if len(hashes) > 0 {
		quoted := quoteSlice(hashes, `"`)
		hq.SPL = append(hq.SPL, fmt.Sprintf(`index=* (%s)`, joinPrefixed("sha256=", quoted, " OR ")))
		hq.KQL = append(hq.KQL, fmt.Sprintf(`DeviceProcessEvents | where SHA256 in~ (%s)`, strings.Join(quoted, ", ")))
		hq.Zeek = append(hq.Zeek, fmt.Sprintf(`jq '%s' files.log`, escapeSingleQuotedShell(fmt.Sprintf(`select(.sha256 == %s)`, strings.Join(quoted, " or .sha256 == ")))))
	}
	if len(domains) > 0 {
		quoted := quoteSlice(domains, `"`)
		hq.SPL = append(hq.SPL, fmt.Sprintf(`index=* (%s)`, joinPrefixed("query=", quoted, " OR ")))
		hq.KQL = append(hq.KQL, fmt.Sprintf(`DnsEvents | where Name in~ (%s)`, strings.Join(quoted, ", ")))
		hq.Zeek = append(hq.Zeek, fmt.Sprintf(`jq '%s' dns.log`, escapeSingleQuotedShell(fmt.Sprintf(`select(.query == %s)`, strings.Join(quoted, " or .query == ")))))
	}
	if len(ips) > 0 {
		quoted := quoteSlice(ips, `"`)
		hq.SPL = append(hq.SPL, fmt.Sprintf(`index=* (%s)`, joinPrefixed("dest_ip=", quoted, " OR ")))
		hq.KQL = append(hq.KQL, fmt.Sprintf(`DeviceNetworkEvents | where RemoteIP in (%s)`, strings.Join(quoted, ", ")))
		hq.Zeek = append(hq.Zeek, fmt.Sprintf(`jq '%s' conn.log`, escapeSingleQuotedShell(fmt.Sprintf(`select(."id.resp_h" == %s)`, strings.Join(quoted, ` or ."id.resp_h" == `)))))
	}
	return hq
}

func escapeSingleQuotedShell(s string) string {
	return strings.ReplaceAll(s, `'`, `'\''`)
}

func quoteSlice(items []string, q string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		s = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
		esc := strings.ReplaceAll(s, `\`, `\\`)
		esc = strings.ReplaceAll(esc, q, `\`+q)
		out[i] = q + esc + q
	}
	return out
}

func joinPrefixed(prefix string, items []string, sep string) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = prefix + it
	}
	return strings.Join(parts, sep)
}

// FormatText renders a concise human-readable blast-radius trace summary.
func FormatText(res Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Blast-radius trace (depth=%d): seeds=%d nodes=%d edges=%d facts=%d techniques=%d\n",
		res.Depth, len(res.Seeds), len(res.Nodes), len(res.Edges), len(res.Facts), len(res.Techniques))
	for _, hn := range res.Nodes {
		fmt.Fprintf(&b, "  [hop %d] %s:%s\n", hn.Hop, hn.Node.Kind, hn.Node.Key)
	}
	if len(res.Facts) > 0 {
		b.WriteString("\nFacts in subgraph:\n")
		for _, f := range res.Facts {
			fmt.Fprintf(&b, "  [%-8s] %-18s %s (%s)\n", f.Severity, f.RuleID, f.Title, f.AnchorRef)
		}
	}
	if len(res.HuntQueries.SPL) > 0 || len(res.HuntQueries.KQL) > 0 || len(res.HuntQueries.Zeek) > 0 {
		b.WriteString("\nDefensive Hunt Queries:\n")
		for _, q := range res.HuntQueries.SPL {
			fmt.Fprintf(&b, "  SPL : %s\n", q)
		}
		for _, q := range res.HuntQueries.KQL {
			fmt.Fprintf(&b, "  KQL : %s\n", q)
		}
		for _, q := range res.HuntQueries.Zeek {
			fmt.Fprintf(&b, "  ZEEK: %s\n", q)
		}
	}
	return b.String()
}
