package adapters

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type bundletraceReport struct {
	SchemaVersion      string   `json:"schema_version"`
	GeneratedAt        string   `json:"generated_at"`
	Target             string   `json:"target"`
	ArtifactKind       string   `json:"artifact_kind"`
	TargetDigestSHA256 string   `json:"target_digest_sha256"`
	Bundlers           []string `json:"bundlers"`
	NativeBinaries     []string `json:"native_binaries"`
	Components         []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
		Source  string `json:"source"`
		File    string `json:"file"`
		SHA256  string `json:"sha256"`
	} `json:"components"`
	ExternalServices []struct {
		Host          string `json:"host"`
		Scheme        string `json:"scheme"`
		Category      string `json:"category"`
		EndpointCount int    `json:"endpoint_count"`
	} `json:"external_services"`
	Findings []struct {
		RuleID      string `json:"rule_id"`
		Title       string `json:"title"`
		Severity    string `json:"severity"`
		Category    string `json:"category"`
		CWE         string `json:"cwe"`
		File        string `json:"file"`
		Line        int    `json:"line"`
		Snippet     string `json:"snippet"`
		Message     string `json:"message"`
		Remediation string `json:"remediation"`
		Fingerprint string `json:"fingerprint"`
	} `json:"findings"`
	ElectronBinary *struct {
		Fuses struct {
			BinaryPath             string `json:"binary_path"`
			Found                  bool   `json:"found"`
			Offset                 *int64 `json:"offset"`
			ElectronVersion        string `json:"electron_version"`
			VulnerableCVE202670597 bool   `json:"vulnerable_cve_2026_70597"`
			Grade                  string `json:"grade"`
		} `json:"fuses"`
		Signing struct {
			BinaryPath            string   `json:"binary_path"`
			Format                string   `json:"format"`
			Signed                bool     `json:"signed"`
			Adhoc                 bool     `json:"adhoc"`
			HardenedRuntime       bool     `json:"hardened_runtime"`
			TeamID                string   `json:"team_id"`
			SigningID             string   `json:"signing_id"`
			InjectionEntitlements []string `json:"injection_entitlements"`
		} `json:"signing"`
	} `json:"electron_binary"`
}

// ParseBundletraceJSON parses "bundletrace scan --format json" output into anchored nodes, edges, and facts.
func ParseBundletraceJSON(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var rep bundletraceReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return delta, fmt.Errorf("parse bundletrace json: %w", err)
	}
	target := resolveSourcePath(firstNonEmpty(rep.Target, pc.TargetPath), pc)
	sha := rep.TargetDigestSHA256
	if !redact.IsHexSHA256(sha) {
		sha = pc.resolveEvidenceHash(rep.Target, raw)
	}

	rootKind := "file"
	if rep.ArtifactKind == "electron-asar" || rep.ElectronBinary != nil {
		rootKind = "electron_app"
	}
	rootMeta := map[string]any{
		"tool":            "bundletrace",
		"artifact_kind":   rep.ArtifactKind,
		"bundlers":        rep.Bundlers,
		"native_binaries": len(rep.NativeBinaries),
	}
	if rep.ElectronBinary != nil {
		eb := rep.ElectronBinary
		rootMeta["fuse_wire_found"] = eb.Fuses.Found
		if strings.TrimSpace(eb.Fuses.Grade) != "" {
			rootMeta["fuse_grade"] = eb.Fuses.Grade
		}
		if strings.TrimSpace(eb.Fuses.ElectronVersion) != "" {
			rootMeta["electron_version"] = eb.Fuses.ElectronVersion
		}
		if eb.Fuses.Offset != nil && *eb.Fuses.Offset > 0 {
			rootMeta["fuse_offset"] = *eb.Fuses.Offset
		}
		if strings.TrimSpace(eb.Signing.Format) != "" {
			rootMeta["binary_format"] = eb.Signing.Format
		}
		rootMeta["binary_signed"] = eb.Signing.Signed
		rootMeta["hardened_runtime"] = eb.Signing.HardenedRuntime
	}
	delta.Nodes = append(delta.Nodes, store.Node{
		Kind:  rootKind,
		Key:   target,
		Label: filepath.Base(target),
		Meta:  rootMeta,
	})
	if rep.ElectronBinary != nil {
		eb := rep.ElectronBinary
		var bp string
		if strings.TrimSpace(eb.Fuses.BinaryPath) != "" {
			bp = resolveSourcePath(eb.Fuses.BinaryPath, pc)
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: bp, Label: filepath.Base(bp)})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: rootKind, SrcKey: target, Rel: "executes_binary",
				DstKind: "file", DstKey: bp, EvidenceRef: "bundletrace:electron_binary",
			})
		}
		if strings.TrimSpace(eb.Signing.BinaryPath) != "" {
			sp := resolveSourcePath(eb.Signing.BinaryPath, pc)
			if sp != bp {
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: sp, Label: filepath.Base(sp)})
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: rootKind, SrcKey: target, Rel: "signed_binary",
					DstKind: "file", DstKey: sp, EvidenceRef: "bundletrace:signing",
				})
			}
		}
	}

	for _, s := range rep.ExternalServices {
		host := strings.ToLower(strings.TrimSpace(s.Host))
		if host == "" {
			continue
		}
		delta.Nodes = append(delta.Nodes, store.Node{
			Kind:  "domain",
			Key:   host,
			Label: host,
			Meta:  map[string]any{"category": s.Category, "scheme": s.Scheme, "endpoints": s.EndpointCount},
		})
		delta.Edges = append(delta.Edges, store.EdgeInput{
			SrcKind: rootKind, SrcKey: target, Rel: "contacts_service",
			DstKind: "domain", DstKey: host, EvidenceRef: "bundletrace:" + s.Category,
		})
	}

	for _, c := range rep.Components {
		if strings.TrimSpace(c.Purl) == "" {
			continue
		}
		label := c.Name
		if strings.TrimSpace(c.Version) != "" {
			label = c.Name + "@" + c.Version
		}
		delta.Nodes = append(delta.Nodes, store.Node{
			Kind:  "package",
			Key:   c.Purl,
			Label: label,
			Meta:  map[string]any{"source": c.Source, "file": c.File},
		})
		delta.Edges = append(delta.Edges, store.EdgeInput{
			SrcKind: rootKind, SrcKey: target, Rel: "bundles_package",
			DstKind: "package", DstKey: c.Purl, EvidenceRef: firstNonEmpty(c.File, c.Source),
		})
	}

	for i, fn := range rep.Findings {
		src := resolveSourcePath(firstNonEmpty(fn.File, rep.Target), pc)
		anchor := fmt.Sprintf("%s:%d:%s", src, fn.Line, fn.RuleID)
		if fn.Line <= 0 {
			if rep.ElectronBinary != nil && rep.ElectronBinary.Fuses.Offset != nil && *rep.ElectronBinary.Fuses.Offset > 0 && strings.HasPrefix(strings.ToUpper(fn.RuleID), "BT-FUSE-") {
				anchor = fmt.Sprintf("offset:0x%x:%s", *rep.ElectronBinary.Fuses.Offset, fn.RuleID)
			} else {
				anchor = fmt.Sprintf("finding:%d:%s", i+1, fn.RuleID)
			}
		}
		detail := fn.Message
		if fn.CWE != "" {
			detail = fmt.Sprintf("[%s] %s", fn.CWE, detail)
		}
		if fn.Snippet != "" {
			detail += " | snippet: " + fn.Snippet
		}
		if fn.Remediation != "" {
			detail += " | remediation: " + fn.Remediation
		}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})
		links := []store.NodeRef{
			{Kind: rootKind, Key: target, Role: "artifact"},
			{Kind: "file", Key: src, Role: "source"},
		}
		if fn.RuleID == "BT-CVE-001" {
			// Link exact CVE package finding back to matching component PURL when present.
			if pkgTok, _, ok := strings.Cut(strings.TrimSpace(fn.Snippet), " "); ok && strings.Contains(pkgTok, "@") {
				name, ver, _ := strings.Cut(pkgTok, "@")
				if strings.HasPrefix(pkgTok, "@") {
					if idx := strings.LastIndex(pkgTok, "@"); idx > 0 {
						name, ver = pkgTok[:idx], pkgTok[idx+1:]
					}
				}
				if name != "" && ver != "" {
					purl := fmt.Sprintf("pkg:npm/%s@%s", strings.ReplaceAll(name, "@", "%40"), ver)
					delta.Nodes = append(delta.Nodes, store.Node{Kind: "package", Key: purl, Label: pkgTok})
					links = append(links, store.NodeRef{Kind: "package", Key: purl, Role: "vulnerable_package"})
				}
			}
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         fn.RuleID,
			Severity:       strings.ToUpper(firstNonEmpty(fn.Severity, "MEDIUM")),
			Title:          redact.ScrubText(fn.Title),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			ObservedAt:     rep.GeneratedAt,
			Links:          links,
		})
	}
	return delta, nil
}
