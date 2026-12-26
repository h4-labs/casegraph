package adapters

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type mcpDiffReport struct {
	GeneratedAt  string `json:"generatedAt"`
	BeforeSource string `json:"beforeSource"`
	AfterSource  string `json:"afterSource"`
	Format       string `json:"format"`
	Findings     []struct {
		RuleID   string `json:"ruleId"`
		CWE      string `json:"cwe"`
		Severity string `json:"severity"`
		Target   string `json:"target"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		Before   string `json:"before"`
		After    string `json:"after"`
	} `json:"findings"`
}

// ParseMCPDiff parses "mcp-diff diff --format json" output into anchored facts and entities.
func ParseMCPDiff(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var rep mcpDiffReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return delta, fmt.Errorf("parse mcp-diff json: %w", err)
	}
	src := resolveSourcePath(firstNonEmpty(rep.AfterSource, pc.TargetPath), pc)
	sha := pc.resolveEvidenceHash(rep.AfterSource, raw)
	delta.Nodes = append(delta.Nodes, store.Node{Kind: "agent_session", Key: "mcp:" + filepath.Base(src), Label: "mcp:" + filepath.Base(src)})
	for i, f := range rep.Findings {
		anchor := fmt.Sprintf("mcp-diff:%d:%s:%s", i+1, f.RuleID, f.Target)
		detail := f.Detail
		if f.CWE != "" {
			detail = fmt.Sprintf("[%s] %s", f.CWE, detail)
		}
		if f.Before != "" || f.After != "" {
			detail += fmt.Sprintf(" (before=%s after=%s)", f.Before, f.After)
		}
		links := []store.NodeRef{{Kind: "agent_session", Key: "mcp:" + filepath.Base(src), Role: "snapshot"}}
		if host := extractMCPHost(f.Target, f.After); host != "" {
			kind := "domain"
			if net.ParseIP(host) != nil {
				kind = "ip"
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: kind, Key: host, Label: host})
			links = append(links, store.NodeRef{Kind: kind, Key: host, Role: "target"})
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         firstNonEmpty(f.RuleID, "MCP-DIFF-DRIFT"),
			Severity:       firstNonEmpty(f.Severity, "MEDIUM"),
			Title:          redact.ScrubText(firstNonEmpty(f.Title, "MCP drift detected")),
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

func extractMCPHost(target, after string) string {
	// Prefer explicit URL host from the After field (including "<transport> <url>" and non-HTTP schemes).
	for _, tok := range strings.Fields(after) {
		if u, err := url.Parse(tok); err == nil {
			switch strings.ToLower(u.Scheme) {
			case "http", "https", "ws", "wss", "gopher", "ftp", "ldap", "ldaps", "dict":
				if u.Hostname() != "" {
					return strings.ToLower(u.Hostname())
				}
			}
		}
	}
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" || strings.ContainsAny(t, " /\\") || !strings.Contains(t, ".") {
		return ""
	}
	for _, pfx := range []string{"io.github.", "io.gitlab.", "ai.smithery."} {
		if strings.HasPrefix(t, pfx) {
			return ""
		}
	}
	for _, fileExt := range []string{".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".json", ".yml", ".yaml", ".toml", ".md", ".txt", ".sh", ".exe", ".dll", ".db", ".sqlite", ".rs", ".java", ".rb", ".ps1"} {
		if strings.HasSuffix(t, fileExt) {
			return ""
		}
	}
	return t
}
