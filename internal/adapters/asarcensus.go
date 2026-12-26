package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type asarCensusReport struct {
	Target     string `json:"target"`
	BinaryPath string `json:"binaryPath"`
	AsarPath   string `json:"asarPath"`
	Fuses      *struct {
		BinaryPath      string            `json:"binaryPath"`
		Found           bool              `json:"found"`
		Offset          int64             `json:"offset"`
		ElectronVersion string            `json:"electronVersion"`
		ByName          map[string]string `json:"byName"`
	} `json:"fuses"`
	Findings []struct {
		RuleID      string `json:"ruleId"`
		CWE         string `json:"cwe"`
		Severity    string `json:"severity"`
		Target      string `json:"target"`
		Location    string `json:"location"`
		Title       string `json:"title"`
		Detail      string `json:"detail"`
		Remediation string `json:"remediation"`
		Fingerprint string `json:"fingerprint"`
	} `json:"findings"`
}

// ParseAsarCensus parses "asar-census scan --format json" output.
func ParseAsarCensus(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var rep asarCensusReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return delta, fmt.Errorf("parse asar-census json: %w", err)
	}
	appKey := resolveSourcePath(rep.Target, pc)
	appMeta := map[string]any{}
	if rep.Fuses != nil {
		appMeta["electron_version"] = rep.Fuses.ElectronVersion
		appMeta["fuse_wire_found"] = rep.Fuses.Found
		if rep.Fuses.Offset > 0 {
			appMeta["fuse_offset"] = rep.Fuses.Offset
		}
	}
	delta.Nodes = append(delta.Nodes, store.Node{
		Kind:  "electron_app",
		Key:   appKey,
		Label: filepath.Base(appKey),
		Meta:  appMeta,
	})
	if rep.BinaryPath != "" {
		bp := resolveSourcePath(rep.BinaryPath, pc)
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: bp, Label: filepath.Base(bp)})
		delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "electron_app", SrcKey: appKey, Rel: "executes_binary", DstKind: "file", DstKey: bp, EvidenceRef: "binary"})
	}
	if rep.AsarPath != "" {
		ap := resolveSourcePath(rep.AsarPath, pc)
		if ap != appKey {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "electron_app", Key: ap, Label: filepath.Base(ap)})
			delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "electron_app", SrcKey: appKey, Rel: "loads_asar", DstKind: "electron_app", DstKey: ap, EvidenceRef: "asar"})
		}
	}
	for i, fn := range rep.Findings {
		src := resolveSourcePath(fn.Target, pc)
		sha := pc.resolveEvidenceHash(fn.Target, raw)
		anchor := fn.Location
		if anchor == "" {
			if rep.Fuses != nil && rep.Fuses.Offset > 0 && strings.HasPrefix(fn.RuleID, "FUSE-") {
				anchor = fmt.Sprintf("offset:0x%x:%s", rep.Fuses.Offset, fn.RuleID)
			} else {
				anchor = fmt.Sprintf("finding:%d:%s", i+1, fn.RuleID)
			}
		}
		detail := fn.Detail
		if fn.CWE != "" {
			detail = fmt.Sprintf("[%s] %s", fn.CWE, detail)
		}
		if fn.Remediation != "" {
			detail += " | remediation: " + fn.Remediation
		}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})
		links := []store.NodeRef{
			{Kind: "electron_app", Key: appKey, Role: "app"},
			{Kind: "file", Key: src, Role: "source"},
		}
		if strings.TrimSpace(fn.Fingerprint) != "" {
			if fp := redact.CanonicalSecretFP(fn.Fingerprint); fp != "" {
				delta.Nodes = append(delta.Nodes, store.Node{
					Kind:  "secret_fp",
					Key:   fp,
					Label: fn.RuleID + " (" + fp + ")",
					Meta:  map[string]any{"tool": "asar-census", "rule_id": fn.RuleID},
				})
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "file", SrcKey: src, Rel: "contains_secret_fp",
					DstKind: "secret_fp", DstKey: fp, EvidenceRef: anchor,
				})
				links = append(links, store.NodeRef{Kind: "secret_fp", Key: fp, Role: "credential_fp"})
			}
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         fn.RuleID,
			Severity:       fn.Severity,
			Title:          redact.ScrubText(fn.Title),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			Links:          links,
		})
	}
	return delta, nil
}
