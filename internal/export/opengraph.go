package export

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// ToBloodHoundOpenGraph exports the dual graph in SpecterOps BloodHound OpenGraph v8 JSON format.
// Constraints enforced per SpecterOps schema:
//   - metadata contains ONLY "source_kind" (additionalProperties: false)
//   - node IDs contain NO colons (deterministic SHA-256 prefix IDs)
//   - node kinds never exceed 3 labels and use custom CG* prefixes
//   - properties remain flat key-value primitives
func ToBloodHoundOpenGraph(snap store.Snapshot) ([]byte, error) {
	idFor := func(kind, key string) string {
		sum := sha256.Sum256([]byte("casegraph-og:" + kind + "\x00" + key))
		return "cg-" + hex.EncodeToString(sum[:12])
	}

	nodes := make([]map[string]any, 0, len(snap.Nodes)+len(snap.Facts))
	nodeIDMap := map[int64]string{}
	seenNode := map[string]bool{}
	addNode := func(id string, kinds []string, props map[string]any) {
		if seenNode[id] {
			return
		}
		seenNode[id] = true
		if len(kinds) > 3 {
			kinds = kinds[:3]
		}
		nodes = append(nodes, map[string]any{
			"id":         id,
			"kinds":      kinds,
			"properties": props,
		})
	}

	for _, n := range snap.Nodes {
		id := idFor(n.Kind, n.Key)
		nodeIDMap[n.ID] = id
		addNode(id, []string{ogKind(n.Kind)}, map[string]any{
			"name":       n.Label,
			"entity_key": n.Key,
			"kind":       n.Kind,
			"case_name":  snap.Summary.Case.Name,
		})
	}

	edges := make([]map[string]any, 0, len(snap.Edges)+len(snap.Facts))
	seenEdge := map[string]bool{}
	addEdge := func(srcID, dstID, kind string) {
		if srcID == "" || dstID == "" || srcID == dstID {
			return
		}
		k := srcID + "|" + kind + "|" + dstID
		if seenEdge[k] {
			return
		}
		seenEdge[k] = true
		edges = append(edges, map[string]any{
			"kind":  kind,
			"start": map[string]string{"match_by": "id", "value": srcID},
			"end":   map[string]string{"match_by": "id", "value": dstID},
		})
	}

	for _, ed := range snap.Edges {
		addEdge(nodeIDMap[ed.SrcNodeID], nodeIDMap[ed.DstNodeID], ogEdgeKind(ed.Rel))
	}

	// Include non-INFO findings as CGFinding / CGCorrelation nodes linked to observables.
	for _, f := range snap.Facts {
		if strings.EqualFold(f.Severity, "INFO") {
			continue
		}
		idKey := f.RuleID + "|" + f.SkillID + "|" + f.EvidenceSHA256 + "|" + f.AnchorRef
		if f.EvidenceSHA256 == "" && f.AnchorRef == "" {
			idKey = f.RuleID + "|" + f.SkillID + "|" + f.Title + "|" + f.Detail
		}
		fid := idFor("fact", idKey)
		fk := "CGFinding"
		if strings.HasPrefix(strings.ToUpper(f.RuleID), "CORR-") || f.SkillID == "correlate" {
			fk = "CGCorrelation"
		}
		addNode(fid, []string{fk}, map[string]any{
			"name":            f.RuleID + " " + f.Title,
			"rule_id":         f.RuleID,
			"severity":        f.Severity,
			"collector":       f.SkillID,
			"source_path":     redact.ScrubText(f.SourcePath),
			"anchor_ref":      f.AnchorRef,
			"evidence_sha256": f.EvidenceSHA256,
		})
		for _, nid := range f.LinkedNodeIDs {
			addEdge(fid, nodeIDMap[nid], "CGTargets")
		}
	}

	doc := map[string]any{
		"metadata": map[string]string{
			"source_kind": "Casegraph",
		},
		"graph": map[string]any{
			"nodes": nodes,
			"edges": edges,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func ogKind(k string) string {
	switch k {
	case "host":
		return "CGHost"
	case "user":
		return "CGUser"
	case "file":
		return "CGFile"
	case "process":
		return "CGProcess"
	case "ip":
		return "CGIPAddress"
	case "domain":
		return "CGDomain"
	case "hash":
		return "CGHash"
	case "secret_fp":
		return "CGSecretFP"
	case "package":
		return "CGPackage"
	case "cve":
		return "CGVulnerability"
	case "workflow":
		return "CGWorkflow"
	case "electron_app":
		return "CGElectronApp"
	case "agent_session":
		return "CGAgentSession"
	default:
		return "CGObservable"
	}
}

func ogEdgeKind(rel string) string {
	clean := strings.ReplaceAll(strings.TrimSpace(rel), "-", "_")
	switch strings.ToLower(clean) {
	case "affected_by":
		return "CGAffectedBy"
	case "depends_on":
		return "CGDependsOn"
	case "contains_pkg":
		return "CGContainsPackage"
	case "exposes_secret":
		return "CGExposesSecret"
	case "has_sha256":
		return "CGHasSHA256"
	case "queried_domain", "tls_sni", "http_host":
		return "CGContactedDomain"
	case "connected_to":
		return "CGConnectedTo"
	case "served_hash":
		return "CGServedHash"
	case "ran_process":
		return "CGRanProcess"
	case "active_on":
		return "CGActiveOn"
	default:
		return "CGRelatedTo"
	}
}
