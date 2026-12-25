package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	Fingerprint string `json:"Fingerprint"`
	Secret      string `json:"Secret"`
	Match       string `json:"Match"`
}

type betterleaksEnvelope struct {
	SchemaVersion string               `json:"schema_version"`
	Findings      []betterleaksFinding `json:"findings"`
}

type betterleaksFinding struct {
	RuleID      string `json:"rule_id"`
	Description string `json:"description"`
	Confidence  string `json:"confidence"`
	Severity    string `json:"severity"`
	Match       struct {
		Full        string  `json:"full"`
		Value       string  `json:"value"`
		Entropy     float64 `json:"entropy"`
		Fingerprint string  `json:"fingerprint"`
	} `json:"match"`
	Location struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	} `json:"location"`
}

type normalizedSecret struct {
	ruleID      string
	description string
	file        string
	line        int
	severity    string
	fingerprint string
	rawValue    string
}

// ParseSecretScan parses both gitleaks v8 JSON arrays and betterleaks v2 (schema_version "1")
// JSON envelopes. Raw secret/match values are hashed into 16-hex SHA-256 prefixes and discarded.
func ParseSecretScan(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return delta, nil
	}

	var items []normalizedSecret
	if strings.HasPrefix(trimmed, "{") {
		var env betterleaksEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return delta, fmt.Errorf("parse betterleaks json: %w", err)
		}
		for _, bf := range env.Findings {
			sev := firstNonEmpty(bf.Severity, bf.Confidence, "HIGH")
			items = append(items, normalizedSecret{
				ruleID:      firstNonEmpty(bf.RuleID, "generic-secret"),
				description: firstNonEmpty(bf.Description, "Potential hardcoded credential"),
				file:        bf.Location.Path,
				line:        bf.Location.StartLine,
				severity:    sev,
				fingerprint: bf.Match.Fingerprint,
				rawValue:    firstNonEmpty(bf.Match.Value, bf.Match.Full),
			})
		}
	} else {
		var gl []gitleaksFinding
		if err := json.Unmarshal(raw, &gl); err != nil {
			return delta, fmt.Errorf("parse gitleaks json: %w", err)
		}
		for _, gf := range gl {
			items = append(items, normalizedSecret{
				ruleID:      firstNonEmpty(gf.RuleID, "generic-secret"),
				description: firstNonEmpty(gf.Description, "Potential hardcoded credential"),
				file:        gf.File,
				line:        gf.StartLine,
				severity:    "HIGH",
				fingerprint: gf.Fingerprint,
				rawValue:    firstNonEmpty(gf.Secret, gf.Match),
			})
		}
	}

	for _, it := range items {
		// Never persist raw secrets; normalize to canonical 12-hex SHA-256 prefix
		// so CORR-001 joins identical keys across agentir, betterleaks, and gitleaks.
		var fp string
		normFP := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(it.fingerprint)), "sha256:")
		switch {
		case redact.IsHexSHA256(normFP):
			fp = redact.CanonicalSecretFP(normFP)
		case it.rawValue != "" && !strings.Contains(it.rawValue, "REDACTED"):
			fp = redact.Fingerprint12(it.rawValue)
		case it.fingerprint != "":
			fp = redact.Fingerprint12(it.fingerprint)
		default:
			fp = redact.Fingerprint12(fmt.Sprintf("%s:%s:%d", it.ruleID, it.file, it.line))
		}

		src := resolveSourcePath(it.file, pc)
		sha := pc.resolveEvidenceHash(it.file, raw)
		anchor := fmt.Sprintf("line:%d:rule:%s", it.line, it.ruleID)
		if it.line <= 0 {
			anchor = fmt.Sprintf("rule:%s:fp:%s", it.ruleID, fp)
		}

		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "file", Key: src, Label: filepath.Base(src)},
			store.Node{Kind: "secret_fp", Key: fp, Label: it.ruleID + " (" + fp + ")", Meta: map[string]any{"rule_id": it.ruleID}},
		)
		delta.Edges = append(delta.Edges, store.EdgeInput{
			SrcKind: "file", SrcKey: src, Rel: "contains_secret_fp",
			DstKind: "secret_fp", DstKey: fp, EvidenceRef: anchor,
		})
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "SECRET-" + strings.ToUpper(strings.ReplaceAll(it.ruleID, "_", "-")),
			Severity:       it.severity,
			Title:          fmt.Sprintf("%s (fp:%s)", redact.ScrubText(it.description), fp),
			Detail:         fmt.Sprintf("rule=%s file=%s line=%d (raw value redacted before storage)", it.ruleID, filepath.Base(src), it.line),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			Links: []store.NodeRef{
				{Kind: "file", Key: src, Role: "source"},
				{Kind: "secret_fp", Key: fp, Role: "credential_fp"},
			},
		})
	}
	return delta, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
