package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type trivyReport struct {
	ArtifactName string        `json:"ArtifactName"`
	Results      []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target            string           `json:"Target"`
	Class             string           `json:"Class"`
	Type              string           `json:"Type"`
	Vulnerabilities   []trivyVuln      `json:"Vulnerabilities"`
	Secrets           []trivySecret    `json:"Secrets"`
	Misconfigurations []trivyMisconfig `json:"Misconfigurations"`
}

type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgID            string `json:"PkgID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	PkgIdentifier    struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
}

type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
	Match     string `json:"Match"` // hashed to 12-hex secret_fp and discarded immediately
}

type trivyMisconfig struct {
	ID       string `json:"ID"`
	Title    string `json:"Title"`
	Message  string `json:"Message"`
	Severity string `json:"Severity"`
	Cause    struct {
		StartLine int `json:"StartLine"`
		EndLine   int `json:"EndLine"`
	} `json:"CauseMetadata"`
}

// ParseTrivyJSON ingests native Trivy JSON reports (vulnerabilities, secrets,
// misconfigurations) into the dual graph while hashing secret matches to canonical
// 12-hex secret_fp fingerprints and never persisting raw secret text.
func ParseTrivyJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var doc trivyReport
	if err := json.Unmarshal(raw, &doc); err != nil {
		return delta, fmt.Errorf("parse trivy json: %w", err)
	}

	for _, res := range doc.Results {
		target := firstNonEmpty(res.Target, doc.ArtifactName, pc.TargetPath)
		src := resolveSourcePath(target, pc)
		sha := pc.resolveEvidenceHash(target, raw)

		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})

		for _, v := range res.Vulnerabilities {
			vulnID := strings.ToUpper(strings.TrimSpace(v.VulnerabilityID))
			if vulnID == "" {
				continue
			}
			pkgKey := canonicalPackageKey(v.PkgIdentifier.PURL, v.PkgName, v.InstalledVersion)
			links := []store.NodeRef{
				{Kind: "file", Key: src, Role: "artifact"},
				{Kind: "cve", Key: vulnID, Role: "vulnerability"},
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "cve", Key: vulnID, Label: vulnID})
			if pkgKey != "" {
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "package", Key: pkgKey, Label: firstNonEmpty(v.PkgName+"@"+v.InstalledVersion, pkgKey)})
				links = append(links, store.NodeRef{Kind: "package", Key: pkgKey, Role: "package"})
				delta.Edges = append(delta.Edges,
					store.EdgeInput{SrcKind: "file", SrcKey: src, Rel: "contains_pkg", DstKind: "package", DstKey: pkgKey, EvidenceRef: vulnID},
					store.EdgeInput{SrcKind: "package", SrcKey: pkgKey, Rel: "affected_by", DstKind: "cve", DstKey: vulnID, EvidenceRef: src},
				)
			}
			detail := fmt.Sprintf("pkg=%s | installed=%s | fixed=%s | type=%s", v.PkgName, v.InstalledVersion, firstNonEmpty(v.FixedVersion, "none"), res.Type)
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "TRIVY-" + vulnID,
				Severity:       normalizeTrivySev(v.Severity),
				Title:          redact.ScrubText(firstNonEmpty(v.Title, vulnID+" in "+v.PkgName)),
				Detail:         redact.ScrubText(detail),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      fmt.Sprintf("trivy:vuln:%s:%s", vulnID, firstNonEmpty(v.PkgID, pkgKey)),
				Links:          links,
			})
		}

		for i, sec := range res.Secrets {
			fp := ""
			if strings.TrimSpace(sec.Match) != "" {
				fp = redact.Fingerprint12(strings.TrimSpace(sec.Match))
			} else {
				fp = redact.Fingerprint12(fmt.Sprintf("%s:%s:%d:%d", sec.RuleID, src, sec.StartLine, i+1))
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "secret_fp", Key: fp, Label: fp})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "file", SrcKey: src, Rel: "exposes_secret", DstKind: "secret_fp", DstKey: fp, EvidenceRef: sec.RuleID,
			})
			anchor := fmt.Sprintf("line:%d:trivy-secret:%s", sec.StartLine, sec.RuleID)
			if sec.EndLine > sec.StartLine {
				anchor = fmt.Sprintf("line:%d-%d:trivy-secret:%s", sec.StartLine, sec.EndLine, sec.RuleID)
			}
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "TRIVY-SECRET-" + strings.ToUpper(firstNonEmpty(sec.RuleID, "GENERIC")),
				Severity:       normalizeTrivySev(sec.Severity),
				Title:          redact.ScrubText(fmt.Sprintf("%s (fp:%s)", firstNonEmpty(sec.Title, sec.RuleID), fp)),
				Detail:         redact.ScrubText(fmt.Sprintf("category=%s | secret_fp=%s (raw value discarded)", sec.Category, fp)),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				Links: []store.NodeRef{
					{Kind: "file", Key: src, Role: "source"},
					{Kind: "secret_fp", Key: fp, Role: "secret_fp"},
				},
			})
		}

		for _, mc := range res.Misconfigurations {
			id := strings.ToUpper(strings.TrimSpace(mc.ID))
			if id == "" {
				continue
			}
			anchor := fmt.Sprintf("trivy:misconfig:%s", id)
			if mc.Cause.StartLine > 0 {
				anchor = fmt.Sprintf("line:%d:misconfig:%s", mc.Cause.StartLine, id)
			}
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "TRIVY-MISCONF-" + id,
				Severity:       normalizeTrivySev(mc.Severity),
				Title:          redact.ScrubText(firstNonEmpty(mc.Title, id)),
				Detail:         redact.ScrubText(mc.Message),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				Links:          []store.NodeRef{{Kind: "file", Key: src, Role: "config"}},
			})
		}
	}
	return delta, nil
}

func canonicalPackageKey(purl, name, version string) string {
	purl = strings.TrimSpace(purl)
	if purl != "" {
		if idx := strings.IndexByte(purl, '?'); idx > 0 {
			purl = purl[:idx]
		}
		if idx := strings.IndexByte(purl, '#'); idx > 0 {
			purl = purl[:idx]
		}
		purl = strings.ToLower(purl)
		purl = strings.ReplaceAll(purl, "%40", "@")
		return purl
	}
	name = strings.ToLower(strings.TrimSpace(name))
	version = strings.TrimSpace(version)
	if name == "" {
		return ""
	}
	if version != "" {
		return name + "@" + version
	}
	return name
}

func normalizeTrivySev(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO":
		return strings.ToUpper(strings.TrimSpace(s))
	default:
		return "INFO"
	}
}
