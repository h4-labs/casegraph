package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type grypeReport struct {
	Matches []struct {
		Vulnerability struct {
			ID          string `json:"id"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			DataSource  string `json:"dataSource"`
			Fix         struct {
				Versions []string `json:"versions"`
			} `json:"fix"`
		} `json:"vulnerability"`
		RelatedVulnerabilities []struct {
			ID string `json:"id"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Type      string `json:"type"`
			PURL      string `json:"purl"`
			Locations []struct {
				Path string `json:"path"`
			} `json:"locations"`
		} `json:"artifact"`
	} `json:"matches"`
}

// ParseGrypeJSON parses Anchore Grype JSON vulnerability reports into canonical
// package, file, and CVE nodes with anchored GRYPE-* facts.
func ParseGrypeJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var doc grypeReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return delta, fmt.Errorf("parse grype json: %w", err)
	}

	for _, m := range doc.Matches {
		aliases := make([]string, 0, len(m.RelatedVulnerabilities))
		for _, rv := range m.RelatedVulnerabilities {
			aliases = append(aliases, rv.ID)
		}
		vid := pickCanonicalVulnID(m.Vulnerability.ID, aliases)
		if vid == "" {
			continue
		}

		var rawPath string
		if len(m.Artifact.Locations) > 0 {
			rawPath = m.Artifact.Locations[0].Path
		}
		target := firstNonEmpty(rawPath, pc.TargetPath)
		src := resolveSourcePath(target, pc)
		sha := pc.resolveEvidenceHash(target, raw)

		pkgKey := canonicalPackageKey(m.Artifact.PURL, m.Artifact.Name, m.Artifact.Version)
		if strings.TrimSpace(m.Artifact.PURL) == "" && strings.TrimSpace(m.Artifact.Name) != "" {
			pkgKey = osvToPURL(m.Artifact.Type, m.Artifact.Name, m.Artifact.Version)
		}
		label := m.Artifact.Name
		if m.Artifact.Version != "" {
			label += "@" + m.Artifact.Version
		}
		label = firstNonEmpty(label, pkgKey)

		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "file", Key: src, Label: filepath.Base(src)},
			store.Node{Kind: "cve", Key: vid, Label: vid},
		)
		links := []store.NodeRef{
			{Kind: "file", Key: src, Role: "artifact"},
			{Kind: "cve", Key: vid, Role: "vulnerability"},
		}
		if pkgKey != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "package", Key: pkgKey, Label: label})
			links = append(links, store.NodeRef{Kind: "package", Key: pkgKey, Role: "package"})
			delta.Edges = append(delta.Edges,
				store.EdgeInput{SrcKind: "file", SrcKey: src, Rel: "contains_pkg", DstKind: "package", DstKey: pkgKey, EvidenceRef: vid},
				store.EdgeInput{SrcKind: "package", SrcKey: pkgKey, Rel: "affected_by", DstKind: "cve", DstKey: vid, EvidenceRef: src},
			)
		}

		fixed := "none"
		if len(m.Vulnerability.Fix.Versions) > 0 {
			fixed = strings.Join(m.Vulnerability.Fix.Versions, ",")
		}
		title := firstNonEmpty(m.Vulnerability.Description, vid+" in "+label)
		detail := fmt.Sprintf("grype=%s | pkg=%s | installed=%s | fixed=%s | type=%s",
			m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, fixed, m.Artifact.Type)
		if m.Vulnerability.DataSource != "" {
			detail += " | source=" + m.Vulnerability.DataSource
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "GRYPE-" + vid,
			Severity:       normalizeTrivySev(m.Vulnerability.Severity),
			Title:          redact.ScrubText(title),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      fmt.Sprintf("grype:%s:%s", vid, pkgKey),
			Links:          links,
		})
	}
	return delta, nil
}
