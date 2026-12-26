package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type ocsfEvent struct {
	TimeISO    string `json:"time_iso"`
	ClassUID   int    `json:"class_uid"`
	Severity   string `json:"severity"`
	SeverityID int    `json:"severity_id"`
	Message    string `json:"message"`
	Finding    *struct {
		UID   string `json:"uid"`
		Title string `json:"title"`
		Desc  string `json:"desc"`
	} `json:"finding_info"`
	MCP *struct {
		EventType string `json:"event_type"`
		ToolName  string `json:"tool_name"`
		TargetURI string `json:"target_uri"`
	} `json:"mcp"`
	AIAgent *struct {
		Name       string `json:"name"`
		SessionUID string `json:"session_uid"`
	} `json:"ai_agent"`
	Violations []struct {
		RuleID      string `json:"rule_id"`
		Severity    string `json:"severity"`
		Message     string `json:"message"`
		Title       string `json:"title"`
		Detail      string `json:"detail"`
		Fingerprint string `json:"fingerprint"`
	} `json:"violations"`
	SigmaMatches []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Level string `json:"level"`
	} `json:"sigma_matches"`
}

// ParseOCSFJSONL ingests vendor-neutral OCSF 1.3 Detection Finding JSONL streams
// (including agenttap v0.7+ runtime telemetry).
func ParseOCSFJSONL(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev ocsfEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		links := []store.NodeRef{{Kind: "file", Key: src, Role: "telemetry"}}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: src})
		if ev.AIAgent != nil && ev.AIAgent.Name != "" {
			ak := ev.AIAgent.Name
			if ev.AIAgent.SessionUID != "" {
				ak += ":" + ev.AIAgent.SessionUID
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "agent_session", Key: ak, Label: ev.AIAgent.Name})
			links = append(links, store.NodeRef{Kind: "agent_session", Key: ak, Role: "agent"})
		}
		if ev.MCP != nil && ev.MCP.TargetURI != "" {
			if u, err := url.Parse(ev.MCP.TargetURI); err == nil && u.Hostname() != "" {
				host := strings.ToLower(u.Hostname())
				kind := "domain"
				if net.ParseIP(host) != nil {
					kind = "ip"
				}
				delta.Nodes = append(delta.Nodes, store.Node{Kind: kind, Key: host, Label: host})
				links = append(links, store.NodeRef{Kind: kind, Key: host, Role: "target"})
			}
		}

		addFact := func(ruleID, sev, title, detail, anchor string, extraLinks ...store.NodeRef) {
			fLinks := links
			if len(extraLinks) > 0 {
				fLinks = append(append([]store.NodeRef{}, links...), extraLinks...)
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
				ObservedAt:     ev.TimeISO,
				Links:          fLinks,
			})
		}

		for _, v := range ev.Violations {
			anchor := fmt.Sprintf("ocsf:line:%d:%s", lineNo, v.RuleID)
			var extra []store.NodeRef
			if strings.TrimSpace(v.Fingerprint) != "" {
				fp := redact.CanonicalSecretFP(v.Fingerprint)
				if fp != "" {
					delta.Nodes = append(delta.Nodes, store.Node{
						Kind:  "secret_fp",
						Key:   fp,
						Label: firstNonEmpty(v.RuleID, "OCSF-VIOLATION") + " (" + fp + ")",
						Meta:  map[string]any{"rule_id": v.RuleID},
					})
					delta.Edges = append(delta.Edges, store.EdgeInput{
						SrcKind: "file", SrcKey: src, Rel: "contains_secret_fp",
						DstKind: "secret_fp", DstKey: fp, EvidenceRef: anchor,
					})
					extra = append(extra, store.NodeRef{Kind: "secret_fp", Key: fp, Role: "credential_fp"})
				}
			}
			addFact(firstNonEmpty(v.RuleID, "OCSF-VIOLATION"), firstNonEmpty(v.Severity, ev.Severity, "HIGH"),
				firstNonEmpty(v.Title, v.Message, ev.Message, v.RuleID), firstNonEmpty(v.Detail, v.Message, ev.Message), anchor, extra...)
		}
		for _, sm := range ev.SigmaMatches {
			addFact("SIGMA-"+strings.ToUpper(firstNonEmpty(sm.ID, "MATCH")), firstNonEmpty(sm.Level, ev.Severity, "HIGH"),
				firstNonEmpty(sm.Title, "Sigma match"), ev.Message, fmt.Sprintf("ocsf:line:%d:sigma:%s", lineNo, sm.ID))
		}
		if len(ev.Violations) == 0 && len(ev.SigmaMatches) == 0 && ev.Finding != nil {
			addFact(firstNonEmpty(ev.Finding.UID, "OCSF-FINDING"), firstNonEmpty(ev.Severity, ocsfSevName(ev.SeverityID)),
				firstNonEmpty(ev.Finding.Title, ev.Message, "OCSF Finding"), ev.Finding.Desc, fmt.Sprintf("ocsf:line:%d", lineNo))
		}
	}
	return delta, sc.Err()
}

func ocsfSevName(id int) string {
	switch id {
	case 5, 6:
		return "CRITICAL"
	case 4:
		return "HIGH"
	case 3:
		return "MEDIUM"
	case 2:
		return "LOW"
	default:
		return "INFO"
	}
}
