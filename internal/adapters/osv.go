package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type osvReport struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Vulnerabilities []struct {
				ID               string   `json:"id"`
				Aliases          []string `json:"aliases"`
				Summary          string   `json:"summary"`
				DatabaseSpecific struct {
					Severity string `json:"severity"`
				} `json:"database_specific"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

// ParseOSVJSON ingests Google osv-scanner JSON output, mapping packages to
// canonical PURL keys so findings correlate seamlessly with Trivy and CycloneDX.
func ParseOSVJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var doc osvReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return delta, fmt.Errorf("parse osv json: %w", err)
	}
	for _, res := range doc.Results {
		target := firstNonEmpty(res.Source.Path, pc.TargetPath)
		src := resolveSourcePath(target, pc)
		sha := pc.resolveEvidenceHash(target, raw)
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})

		for _, pkg := range res.Packages {
			if pkg.Package.Name == "" || len(pkg.Vulnerabilities) == 0 {
				continue
			}
			purl := osvToPURL(pkg.Package.Ecosystem, pkg.Package.Name, pkg.Package.Version)
			label := pkg.Package.Name
			if pkg.Package.Version != "" {
				label += "@" + pkg.Package.Version
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "package", Key: purl, Label: label})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "file", SrcKey: src, Rel: "contains_pkg", DstKind: "package", DstKey: purl, EvidenceRef: res.Source.Type,
			})
			for _, v := range pkg.Vulnerabilities {
				vid := pickCanonicalVulnID(v.ID, v.Aliases)
				if vid == "" {
					continue
				}
				sev := normalizeOSVSev(v.DatabaseSpecific.Severity)
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "cve", Key: vid, Label: vid})
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "package", SrcKey: purl, Rel: "affected_by", DstKind: "cve", DstKey: vid, EvidenceRef: v.ID,
				})
				delta.Facts = append(delta.Facts, store.FactInput{
					HypothesisID:   pc.HypothesisID,
					RuleID:         "OSV-" + vid,
					Severity:       sev,
					Title:          redact.ScrubText(firstNonEmpty(v.Summary, vid+" in "+label)),
					Detail:         redact.ScrubText(fmt.Sprintf("osv=%s ecosystem=%s pkg=%s purl=%s", v.ID, pkg.Package.Ecosystem, label, purl)),
					SourcePath:     src,
					EvidenceSHA256: sha,
					AnchorRef:      fmt.Sprintf("osv:%s:%s", v.ID, purl),
					Links: []store.NodeRef{
						{Kind: "file", Key: src, Role: "lockfile"},
						{Kind: "package", Key: purl, Role: "package"},
						{Kind: "cve", Key: vid, Role: "vulnerability"},
					},
				})
			}
		}
	}
	return delta, nil
}

func osvToPURL(eco, name, ver string) string {
	e := strings.ToLower(strings.TrimSpace(eco))
	switch e {
	case "go", "golang":
		e = "golang"
	case "pypi", "python":
		e = "pypi"
	case "crates.io", "cargo", "rust":
		e = "cargo"
	case "npm":
		e = "npm"
	case "maven":
		e = "maven"
	case "rubygems":
		e = "gem"
	case "nuget":
		e = "nuget"
	default:
		if e == "" {
			e = "generic"
		}
	}
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "%40", "@")
	if ver != "" {
		return "pkg:" + e + "/" + n + "@" + strings.TrimSpace(ver)
	}
	return "pkg:" + e + "/" + n
}

func pickCanonicalVulnID(primary string, aliases []string) string {
	for _, a := range aliases {
		ua := strings.ToUpper(strings.TrimSpace(a))
		if strings.HasPrefix(ua, "CVE-") {
			return ua
		}
	}
	return strings.ToUpper(strings.TrimSpace(primary))
}

func normalizeOSVSev(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "MEDIUM"
	}
}
