package adapters

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type spdxDoc struct {
	SPDXVersion   string             `json:"spdxVersion"`
	SPDXID        string             `json:"SPDXID"`
	Name          string             `json:"name"`
	Packages      []spdxPackage      `json:"packages"`
	Relationships []spdxRelationship `json:"relationships"`
}

type spdxPackage struct {
	SPDXID       string            `json:"SPDXID"`
	Name         string            `json:"name"`
	VersionInfo  string            `json:"versionInfo"`
	ExternalRefs []spdxExternalRef `json:"externalRefs"`
}

type spdxExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

// ParseSPDXJSON parses SPDX 2.2/2.3 JSON SBOMs into canonical package nodes,
// dependency edges, and anchored SBOM-COMP inventory facts.
func ParseSPDXJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var doc spdxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return delta, fmt.Errorf("parse spdx json: %w", err)
	}

	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)
	idToKey := make(map[string]string, len(doc.Packages))

	for _, p := range doc.Packages {
		var purl string
		for _, er := range p.ExternalRefs {
			if strings.EqualFold(strings.TrimSpace(er.ReferenceType), "purl") && strings.TrimSpace(er.ReferenceLocator) != "" {
				purl = strings.TrimSpace(er.ReferenceLocator)
				break
			}
		}
		key := canonicalPackageKey(purl, p.Name, p.VersionInfo)
		if key == "" {
			continue
		}
		if p.SPDXID != "" {
			idToKey[p.SPDXID] = key
		}
		label := key
		if p.Name != "" && p.VersionInfo != "" {
			label = p.Name + "@" + p.VersionInfo
		} else if p.Name != "" {
			label = p.Name
		}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "package", Key: key, Label: label})
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "SBOM-COMP",
			Severity:       "INFO",
			Title:          redact.ScrubText("SBOM component " + label),
			Detail:         redact.ScrubText(fmt.Sprintf("bom_format=%s | spdx_id=%s | purl=%s", firstNonEmpty(doc.SPDXVersion, "SPDX"), p.SPDXID, purl)),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      "spdx:component:" + key,
			Links:          []store.NodeRef{{Kind: "package", Key: key, Role: "component"}},
		})
	}

	for _, rel := range doc.Relationships {
		rt := strings.ToUpper(strings.TrimSpace(rel.RelationshipType))
		var srcID, dstID string
		switch rt {
		case "DEPENDS_ON":
			srcID, dstID = rel.SPDXElementID, rel.RelatedSPDXElement
		case "DEPENDENCY_OF":
			srcID, dstID = rel.RelatedSPDXElement, rel.SPDXElementID
		default:
			continue
		}
		parent := idToKey[srcID]
		child := idToKey[dstID]
		if parent == "" || child == "" || parent == child {
			continue
		}
		delta.Edges = append(delta.Edges, store.EdgeInput{
			SrcKind: "package", SrcKey: parent, Rel: "depends_on", DstKind: "package", DstKey: child, EvidenceRef: "spdx:dep",
		})
	}
	return delta, nil
}
