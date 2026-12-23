package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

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
		RuleID   string `json:"rule_id"`
		Severity string `json:"severity"`
		Message  string `json:"message"`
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
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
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
				dom := strings.ToLower(u.Hostname())
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "domain", Key: dom, Label: dom})
				links = append(links, store.NodeRef{Kind: "domain", Key: dom, Role: "target"})
			}
		}

		addFact := func(ruleID, sev, title, detail, anchor string) {
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         ruleID,
				Severity:       sev,
				Title:          title,
				Detail:         detail,
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				ObservedAt:     ev.TimeISO,
				Links:          links,
			})
		}

		for _, v := range ev.Violations {
			addFact(firstNonEmpty(v.RuleID, "OCSF-VIOLATION"), firstNonEmpty(v.Severity, ev.Severity, "HIGH"),
				firstNonEmpty(v.Message, ev.Message, v.RuleID), ev.Message, fmt.Sprintf("ocsf:line:%d:%s", lineNo, v.RuleID))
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
