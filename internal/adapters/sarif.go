package adapters

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type sarifDoc struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name  string `json:"name"`
			Rules []struct {
				ID               string `json:"id"`
				ShortDescription struct {
					Text string `json:"text"`
				} `json:"shortDescription"`
				DefaultConfiguration struct {
					Level string `json:"level"`
				} `json:"defaultConfiguration"`
				Properties map[string]any `json:"properties"`
			} `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
				EndLine   int `json:"endLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	PartialFingerprints map[string]any `json:"partialFingerprints"`
}

// ParseSARIF ingests any SARIF 2.1.0 report (CodeQL, Opengrep, Semgrep, Trivy,
// OSV-Scanner, Grype, Bandit, Checkov, Ruff, Zizmor, mcpguard, asar-census, etc.)
// into the unified dual graph with zero tool-specific boilerplate.
func ParseSARIF(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var doc sarifDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return delta, fmt.Errorf("parse sarif json: %w", err)
	}
	if len(doc.Runs) == 0 {
		return delta, nil
	}

	for ri, run := range doc.Runs {
		toolName := strings.TrimSpace(run.Tool.Driver.Name)
		if toolName == "" {
			toolName = fmt.Sprintf("sarif-run-%d", ri+1)
		}
		toolSlug := strings.ToUpper(strings.ReplaceAll(toolName, " ", "-"))

		ruleDesc := map[string]string{}
		ruleSev := map[string]string{}
		ruleLevel := map[string]string{}
		for _, rl := range run.Tool.Driver.Rules {
			if rl.ShortDescription.Text != "" {
				ruleDesc[rl.ID] = rl.ShortDescription.Text
			}
			if rl.DefaultConfiguration.Level != "" {
				ruleLevel[rl.ID] = rl.DefaultConfiguration.Level
			}
			if rawSecSev, ok := rl.Properties["security-severity"]; ok {
				switch v := rawSecSev.(type) {
				case string:
					if v != "" {
						ruleSev[rl.ID] = cvssStringSeverity(v)
					}
				case float64:
					ruleSev[rl.ID] = cvssStringSeverity(strconv.FormatFloat(v, 'f', 1, 64))
				}
			}
		}

		for idx, res := range run.Results {
			var uri string
			startLine, endLine := 0, 0
			if len(res.Locations) > 0 {
				uri = res.Locations[0].PhysicalLocation.ArtifactLocation.URI
				startLine = res.Locations[0].PhysicalLocation.Region.StartLine
				endLine = res.Locations[0].PhysicalLocation.Region.EndLine
			}
			uri = strings.TrimPrefix(uri, "file://")
			if unesc, err := url.PathUnescape(uri); err == nil {
				uri = unesc
			}
			// Strip leading slash before Windows drive letter (e.g. "/C:/repo/main.go" -> "C:/repo/main.go").
			if len(uri) >= 3 && uri[0] == '/' && ((uri[1] >= 'A' && uri[1] <= 'Z') || (uri[1] >= 'a' && uri[1] <= 'z')) && uri[2] == ':' {
				uri = uri[1:]
			}
			src := resolveSourcePath(uri, pc)
			sha := pc.resolveEvidenceHash(uri, raw)
			// Prefer embedded evidenceSha256 fingerprint when present (e.g. re-imported casegraph SARIF).
			if res.PartialFingerprints != nil {
				if fpSHA, ok := res.PartialFingerprints["evidenceSha256"].(string); ok && redact.IsHexSHA256(fpSHA) {
					sha = fpSHA
				}
			}

			anchor := fmt.Sprintf("sarif:%s:%d:%s", toolName, idx+1, res.RuleID)
			if startLine > 0 {
				if endLine >= startLine && endLine > 0 {
					anchor = fmt.Sprintf("line:%d-%d:rule:%s", startLine, endLine, res.RuleID)
				} else {
					anchor = fmt.Sprintf("line:%d:rule:%s", startLine, res.RuleID)
				}
			}
			level := firstNonEmpty(res.Level, ruleLevel[res.RuleID])
			sev := sarifSeverity(level, ruleSev[res.RuleID])
			title := firstNonEmpty(ruleDesc[res.RuleID], res.RuleID, "SARIF finding")
			detail := fmt.Sprintf("tool=%s | %s", toolName, strings.TrimSpace(res.Message.Text))
			ruleID := "SARIF-" + toolSlug + "-" + strings.ToUpper(strings.TrimSpace(res.RuleID))
			if res.RuleID == "" {
				ruleID = "SARIF-" + toolSlug + "-FINDING"
			}

			delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})
			links := []store.NodeRef{{Kind: "file", Key: src, Role: "source"}}
			if res.PartialFingerprints != nil {
				for _, k := range []string{"secretSha256", "secretSha256Prefix"} {
					if rawFP, ok := res.PartialFingerprints[k].(string); ok && strings.TrimSpace(rawFP) != "" {
						fp := redact.CanonicalSecretFP(rawFP)
						if fp != "" {
							delta.Nodes = append(delta.Nodes, store.Node{
								Kind:  "secret_fp",
								Key:   fp,
								Label: firstNonEmpty(res.RuleID, toolName) + " (" + fp + ")",
								Meta:  map[string]any{"tool": toolName, "rule_id": res.RuleID},
							})
							delta.Edges = append(delta.Edges, store.EdgeInput{
								SrcKind: "file", SrcKey: src, Rel: "contains_secret_fp",
								DstKind: "secret_fp", DstKey: fp, EvidenceRef: anchor,
							})
							links = append(links, store.NodeRef{Kind: "secret_fp", Key: fp, Role: "credential_fp"})
						}
						break
					}
				}
			}
			lowSrc := strings.ToLower(src)
			if strings.HasPrefix(lowSrc, ".github/workflows/") || strings.Contains(lowSrc, "/.github/workflows/") {
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "workflow", Key: src, Label: filepath.Base(src)})
				links = append(links, store.NodeRef{Kind: "workflow", Key: src, Role: "workflow"})
			}

			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         ruleID,
				Severity:       sev,
				Title:          redact.ScrubText(title),
				Detail:         redact.ScrubText(detail),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				Links:          links,
			})
		}
	}
	return delta, nil
}

func sarifSeverity(level, propSev string) string {
	if propSev != "" {
		return propSev
	}
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return "HIGH"
	case "warning":
		return "MEDIUM"
	case "note":
		return "LOW"
	default:
		return "INFO"
	}
}

func cvssStringSeverity(raw string) string {
	var score float64
	if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%f", &score); err != nil {
		return ""
	}
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return ""
	}
}
