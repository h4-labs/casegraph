package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type agentirReport struct {
	RootPath        string            `json:"rootPath"`
	PermissiveRules []string          `json:"permissiveRules"`
	Exposures       []agentirExposure `json:"exposures"`
}

type agentirExposure struct {
	Kind             string `json:"kind"`
	Severity         string `json:"severity"`
	Fingerprint      string `json:"fingerprint"`
	Mask             string `json:"mask"`
	RotateURL        string `json:"rotateUrl"`
	Agent            string `json:"agent"`
	Layer            string `json:"layer"`
	DeletedOrSidecar bool   `json:"deletedOrSidecar"`
	SourceFile       string `json:"sourceFile"`
}

// ParseAgentIRLeakcheck parses "agentir leakcheck --format json" output.
// Raw secrets are never present in agentir output; nodes index SHA-256 fingerprints only.
func ParseAgentIRLeakcheck(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var rep agentirReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return delta, fmt.Errorf("parse agentir json: %w", err)
	}
	for _, ex := range rep.Exposures {
		src := resolveSourcePath(ex.SourceFile, pc)
		sha := pc.resolveEvidenceHash(ex.SourceFile, raw)
		fp := redact.CanonicalSecretFP(ex.Fingerprint)
		if fp == "" {
			continue
		}
		agentKey := ex.Agent
		if agentKey == "" {
			agentKey = "unknown-agent"
		}
		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "file", Key: src, Label: filepath.Base(src)},
			store.Node{Kind: "agent_session", Key: agentKey + ":" + filepath.Base(src), Label: agentKey + " (" + filepath.Base(src) + ")", Meta: map[string]any{"agent": agentKey, "layer": ex.Layer}},
			store.Node{Kind: "secret_fp", Key: fp, Label: ex.Kind + " (" + fp + ")", Meta: map[string]any{"kind": ex.Kind, "mask": ex.Mask, "rotate_url": ex.RotateURL, "layer": ex.Layer, "deleted_or_sidecar": ex.DeletedOrSidecar}},
		)
		delta.Edges = append(delta.Edges,
			store.EdgeInput{SrcKind: "agent_session", SrcKey: agentKey + ":" + filepath.Base(src), Rel: "stored_in", DstKind: "file", DstKey: src, EvidenceRef: ex.Layer},
			store.EdgeInput{SrcKind: "file", SrcKey: src, Rel: "contains_secret_fp", DstKind: "secret_fp", DstKey: fp, EvidenceRef: "layer:" + ex.Layer},
		)
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "AGENTIR-" + strings.ToUpper(ex.Kind),
			Severity:       ex.Severity,
			Title:          fmt.Sprintf("Exposed %s (%s) in %s", ex.Kind, fp, ex.Layer),
			Detail:         fmt.Sprintf("agent=%s mask=%s deleted_or_sidecar=%t rotate=%s", agentKey, ex.Mask, ex.DeletedOrSidecar, ex.RotateURL),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      fmt.Sprintf("layer:%s:fp:%s", ex.Layer, fp),
			Links: []store.NodeRef{
				{Kind: "file", Key: src, Role: "source"},
				{Kind: "secret_fp", Key: fp, Role: "credential_fp"},
				{Kind: "agent_session", Key: agentKey + ":" + filepath.Base(src), Role: "agent"},
			},
		})
	}
	if len(rep.PermissiveRules) > 0 {
		src := resolveSourcePath(".claude/settings.local.json", pc)
		sha := pc.resolveEvidenceHash(".claude/settings.local.json", raw)
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})
		for i, rule := range rep.PermissiveRules {
			clean := redact.ScrubText(strings.TrimSpace(rule))
			if clean == "" {
				continue
			}
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "AGENTIR-PERMISSIVE-RULE",
				Severity:       "MEDIUM",
				Title:          "Permissive allow-forever agent rule",
				Detail:         clean,
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      fmt.Sprintf("permissions.allow:%d", i),
				Links:          []store.NodeRef{{Kind: "file", Key: src, Role: "source"}},
			})
		}
	}
	return delta, nil
}
