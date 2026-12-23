package adapters

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type cdxBOM struct {
	BOMFormat       string          `json:"bomFormat"`
	SpecVersion     string          `json:"specVersion"`
	Components      []cdxComponent  `json:"components"`
	Dependencies    []cdxDependency `json:"dependencies"`
	Vulnerabilities []cdxVuln       `json:"vulnerabilities"`
}

type cdxComponent struct {
	BomRef  string `json:"bom-ref"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type cdxVuln struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Ratings     []struct {
		Severity string `json:"severity"`
	} `json:"ratings"`
	Affects []struct {
		Ref string `json:"ref"`
	} `json:"affects"`
}

// ParseCycloneDXJSON parses CycloneDX 1.4-1.6 JSON SBOMs into package nodes,
// dependency edges, CVE nodes, and anchored SBOM facts.
func ParseCycloneDXJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var doc cdxBOM
	if err := json.Unmarshal(raw, &doc); err != nil {
		return delta, fmt.Errorf("parse cyclonedx json: %w", err)
	}

	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)
	refToKey := map[string]string{}

	for _, c := range doc.Components {
		key := canonicalPackageKey(c.PURL, c.Name, c.Version)
		if key == "" {
			continue
		}
		if c.BomRef != "" {
			refToKey[c.BomRef] = key
		}
		label := key
		if c.Name != "" && c.Version != "" {
			label = c.Name + "@" + c.Version
		}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "package", Key: key, Label: label})
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "SBOM-COMP",
			Severity:       "INFO",
			Title:          redact.ScrubText("SBOM component " + label),
			Detail:         fmt.Sprintf("bom_format=%s %s | type=%s | purl=%s", firstNonEmpty(doc.BOMFormat, "CycloneDX"), doc.SpecVersion, c.Type, c.PURL),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      "sbom:component:" + key,
			Links:          []store.NodeRef{{Kind: "package", Key: key, Role: "component"}},
		})
	}

	for _, d := range doc.Dependencies {
		parent := refToKey[d.Ref]
		if parent == "" {
			continue
		}
		for _, childRef := range d.DependsOn {
			child := refToKey[childRef]
			if child == "" || child == parent {
				continue
			}
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "package", SrcKey: parent, Rel: "depends_on", DstKind: "package", DstKey: child, EvidenceRef: "sbom:dep",
			})
		}
	}

	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.ID))
		if id == "" {
			continue
		}
		sev := "MEDIUM"
		if len(v.Ratings) > 0 && v.Ratings[0].Severity != "" {
			sev = normalizeTrivySev(v.Ratings[0].Severity)
		}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "cve", Key: id, Label: id})
		links := []store.NodeRef{{Kind: "cve", Key: id, Role: "vulnerability"}}
		for _, a := range v.Affects {
			if pk, ok := refToKey[a.Ref]; ok {
				links = append(links, store.NodeRef{Kind: "package", Key: pk, Role: "package"})
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "package", SrcKey: pk, Rel: "affected_by", DstKind: "cve", DstKey: id, EvidenceRef: "sbom:vuln",
				})
			}
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "SBOM-VULN-" + id,
			Severity:       sev,
			Title:          redact.ScrubText(fmt.Sprintf("SBOM vulnerability %s", id)),
			Detail:         redact.ScrubText(v.Description),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      "sbom:vuln:" + id,
			Links:          links,
		})
	}
	return delta, nil
}
