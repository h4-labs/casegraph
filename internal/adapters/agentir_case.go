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

type agentirCaseReport struct {
	GeneratedAt      string `json:"generatedAt"`
	RootPath         string `json:"rootPath"`
	RecordsTotal     int    `json:"recordsTotal"`
	CarvedDeletedCnt int    `json:"carvedDeletedCount"`
	Findings         []struct {
		RuleID      string `json:"ruleId"`
		CWE         string `json:"cwe"`
		Severity    string `json:"severity"`
		Agent       string `json:"agent"`
		File        string `json:"file"`
		Title       string `json:"title"`
		Detail      string `json:"detail"`
		Remediation string `json:"remediation"`
	} `json:"findings"`
	Sealed []struct {
		Agent  string `json:"agent"`
		Status string `json:"status"`
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"sealedArtifacts"`
	// Reconcile report fields
	WireEventsTotal     *int `json:"wireEventsTotal"`
	WireBlockedTotal    int  `json:"wireBlockedTotal"`
	WireViolationsTotal int  `json:"wireViolationsTotal"`
	WireChainValid      bool `json:"wireChainValid"`
	Discrepancies       []struct {
		RuleID               string `json:"ruleId"`
		WireRuleID           string `json:"wireRuleId"`
		Severity             string `json:"severity"`
		ToolName             string `json:"toolName"`
		SessionID            string `json:"sessionId"`
		WireEventTime        string `json:"wireEventTime"`
		EndpointSource       string `json:"endpointSource"`
		EndpointCorroborated bool   `json:"endpointCorroborated"`
		CarvedCorroborated   bool   `json:"carvedCorroborated"`
		CarvedEvidence       string `json:"carvedEvidence"`
		Detail               string `json:"detail"`
	} `json:"discrepancies"`
}

// ParseAgentIRCase parses both "agentir collect --format json" (CaseReport) and
// "agentir reconcile --format json" (Reconcile Report) into anchored graph facts.
func ParseAgentIRCase(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(strings.TrimSpace(string(raw))) == 0 {
		return delta, nil
	}
	var rep agentirCaseReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return delta, fmt.Errorf("parse agentir case json: %w", err)
	}

	if rep.WireEventsTotal != nil || len(rep.Discrepancies) > 0 {
		for i, d := range rep.Discrepancies {
			src := resolveSourcePath(firstNonEmpty(d.EndpointSource, pc.TargetPath), pc)
			sha := pc.resolveEvidenceHash(d.EndpointSource, raw)
			sessKey := "agentir-reconcile:" + firstNonEmpty(d.SessionID, d.ToolName, filepath.Base(src))
			delta.Nodes = append(delta.Nodes,
				store.Node{Kind: "file", Key: src, Label: filepath.Base(src)},
				store.Node{Kind: "agent_session", Key: sessKey, Label: sessKey},
			)
			links := []store.NodeRef{
				{Kind: "file", Key: src, Role: "source"},
				{Kind: "agent_session", Key: sessKey, Role: "session"},
			}
			if host := extractHostFromText(d.Detail); host != "" {
				kind := "domain"
				if net.ParseIP(host) != nil {
					kind = "ip"
				}
				delta.Nodes = append(delta.Nodes, store.Node{Kind: kind, Key: host, Label: host})
				links = append(links, store.NodeRef{Kind: kind, Key: host, Role: "target"})
			}
			var parts []string
			if strings.TrimSpace(d.Detail) != "" {
				parts = append(parts, strings.TrimSpace(d.Detail))
			}
			if d.WireRuleID != "" {
				parts = append(parts, "wire_rule="+d.WireRuleID)
			}
			if d.ToolName != "" {
				parts = append(parts, "tool="+d.ToolName)
			}
			if d.EndpointCorroborated {
				parts = append(parts, "endpoint_corroborated=true")
			}
			if d.CarvedCorroborated {
				parts = append(parts, "carved_corroborated=true")
			}
			if d.CarvedEvidence != "" {
				parts = append(parts, "carved="+d.CarvedEvidence)
			}
			ruleID := firstNonEmpty(d.RuleID, "RECON-DISCREPANCY")
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         ruleID,
				Severity:       strings.ToUpper(firstNonEmpty(d.Severity, "HIGH")),
				Title:          redact.ScrubText(reconcileTitle(ruleID, d.WireRuleID, d.ToolName)),
				Detail:         redact.ScrubText(strings.Join(parts, " | ")),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      fmt.Sprintf("agentir-reconcile:%d:%s:%s", i+1, ruleID, firstNonEmpty(d.ToolName, d.WireRuleID, "event")),
				ObservedAt:     firstNonEmpty(d.WireEventTime, rep.GeneratedAt),
				Links:          links,
			})
		}
		return delta, nil
	}

	for i, f := range rep.Findings {
		src := resolveSourcePath(firstNonEmpty(f.File, pc.TargetPath), pc)
		sha := pc.resolveEvidenceHash(f.File, raw)
		agentKey := firstNonEmpty(f.Agent, "agentir")
		sessKey := agentKey + ":" + filepath.Base(src)
		delta.Nodes = append(delta.Nodes,
			store.Node{Kind: "file", Key: src, Label: filepath.Base(src)},
			store.Node{Kind: "agent_session", Key: sessKey, Label: agentKey + " (" + filepath.Base(src) + ")", Meta: map[string]any{"agent": agentKey}},
		)
		delta.Edges = append(delta.Edges,
			store.EdgeInput{SrcKind: "agent_session", SrcKey: sessKey, Rel: "stored_in", DstKind: "file", DstKey: src, EvidenceRef: f.RuleID},
		)
		detail := f.Detail
		if f.CWE != "" {
			detail = fmt.Sprintf("[%s] %s", f.CWE, detail)
		}
		if f.Remediation != "" {
			detail += " | remediation=" + f.Remediation
		}
		ruleID := firstNonEmpty(f.RuleID, "AGENTIR-FINDING")
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         ruleID,
			Severity:       strings.ToUpper(firstNonEmpty(f.Severity, "HIGH")),
			Title:          redact.ScrubText(firstNonEmpty(f.Title, ruleID)),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      fmt.Sprintf("agentir-collect:%d:%s", i+1, ruleID),
			ObservedAt:     rep.GeneratedAt,
			Links: []store.NodeRef{
				{Kind: "file", Key: src, Role: "source"},
				{Kind: "agent_session", Key: sessKey, Role: "agent"},
			},
		})
	}
	return delta, nil
}

func reconcileTitle(ruleID, wireRuleID, toolName string) string {
	switch strings.ToUpper(ruleID) {
	case "RECON-WIRE-SSRF-001":
		return firstNonEmpty("Wire SSRF / metadata attempt ("+toolName+")", "Wire SSRF / metadata attempt")
	case "RECON-WIRE-UNICODE-001":
		if toolName != "" {
			return "Wire hidden Unicode smuggling (" + toolName + ")"
		}
		return "Wire hidden Unicode smuggling"
	case "RECON-CHAIN-TAMPER":
		return "Wire OCSF integrity chain verification failed"
	default:
		if wireRuleID != "" && toolName != "" {
			return fmt.Sprintf("%s: %s (%s)", ruleID, wireRuleID, toolName)
		}
		if wireRuleID != "" {
			return fmt.Sprintf("%s: %s", ruleID, wireRuleID)
		}
		return ruleID
	}
}

func extractHostFromText(text string) string {
	for _, tok := range strings.Fields(text) {
		clean := strings.Trim(tok, `"'(),;[]`)
		if u, err := url.Parse(clean); err == nil {
			switch strings.ToLower(u.Scheme) {
			case "http", "https", "ws", "wss", "gopher", "ftp", "ldap", "ldaps", "dict":
				if h := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")); h != "" {
					return h
				}
			}
		}
		if ip := net.ParseIP(clean); ip != nil {
			return ip.String()
		}
	}
	return ""
}
