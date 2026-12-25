package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type suricataEvent struct {
	Timestamp string `json:"timestamp"`
	FlowID    any    `json:"flow_id"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	DestIP    string `json:"dest_ip"`
	SrcPort   int    `json:"src_port"`
	DestPort  int    `json:"dest_port"`
	Proto     string `json:"proto"`
	Host      string `json:"host"`
	Alert     *struct {
		Action      string `json:"action"`
		SignatureID int    `json:"signature_id"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
	DNS *struct {
		Type   string `json:"type"`
		RRName string `json:"rrname"`
		RRType string `json:"rrtype"`
	} `json:"dns"`
	HTTP *struct {
		Hostname string `json:"hostname"`
		URL      string `json:"url"`
		Method   string `json:"http_method"`
		Status   int    `json:"status"`
	} `json:"http"`
	TLS *struct {
		SNI string `json:"sni"`
	} `json:"tls"`
	Fileinfo *struct {
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
		Size     int64  `json:"size"`
	} `json:"fileinfo"`
}

// ParseSuricataEVE parses Suricata eve.json (JSONL) events into entities,
// directed network edges, and anchored facts for correlation with host/PCAP telemetry.
func ParseSuricataEVE(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	seenDomains := map[string]bool{}
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev suricataEvent
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&ev); err != nil {
			continue
		}
		if ev.EventType == "" && ev.SrcIP == "" && ev.DestIP == "" {
			continue
		}

		flowAnchor := formatFlowID(ev.FlowID)
		if flowAnchor == "" {
			flowAnchor = strconv.Itoa(lineNo)
		}
		anchor := fmt.Sprintf("eve:%s:line:%d:flow:%s", ev.EventType, lineNo, flowAnchor)
		ts := normalizeSuricataTimestamp(ev.Timestamp)

		var links []store.NodeRef
		addNode := func(kind, key, label, role string) {
			key = strings.TrimSpace(key)
			if key == "" {
				return
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: kind, Key: key, Label: label})
			links = append(links, store.NodeRef{Kind: kind, Key: key, Role: role})
		}

		if ev.Host != "" {
			addNode("host", strings.ToLower(ev.Host), ev.Host, "sensor")
		}
		if ev.SrcIP != "" {
			addNode("ip", ev.SrcIP, ev.SrcIP, "src_ip")
		}
		if ev.DestIP != "" {
			addNode("ip", ev.DestIP, ev.DestIP, "dest_ip")
		}
		if ev.SrcIP != "" && ev.DestIP != "" {
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "ip", SrcKey: ev.SrcIP, Rel: "connected_to",
				DstKind: "ip", DstKey: ev.DestIP, EvidenceRef: anchor,
			})
		}

		domain := ""
		if ev.DNS != nil && ev.DNS.RRName != "" {
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ev.DNS.RRName), "."))
		} else if ev.TLS != nil && ev.TLS.SNI != "" {
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ev.TLS.SNI), "."))
		} else if ev.HTTP != nil && ev.HTTP.Hostname != "" {
			domain = strings.ToLower(strings.TrimSpace(ev.HTTP.Hostname))
		}
		if domain != "" {
			addNode("domain", domain, domain, "domain")
			if ev.SrcIP != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: ev.SrcIP, Rel: "queried_domain",
					DstKind: "domain", DstKey: domain, EvidenceRef: anchor,
				})
			}
		}

		if ev.Fileinfo != nil && redact.IsHexSHA256(strings.ToLower(ev.Fileinfo.SHA256)) {
			h := strings.ToLower(ev.Fileinfo.SHA256)
			addNode("hash", h, h[:12], "sha256")
			if ev.DestIP != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: ev.DestIP, Rel: "served_hash",
					DstKind: "hash", DstKey: h, EvidenceRef: anchor,
				})
			}
			baseFile := filepath.Base(strings.ReplaceAll(firstNonEmpty(ev.Fileinfo.Filename, h[:12]), `\`, "/"))
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "SURICATA-FILEINFO",
				Severity:       "INFO",
				Title:          redact.ScrubText(fmt.Sprintf("Suricata observed file %s", baseFile)),
				Detail:         fmt.Sprintf("event_type=fileinfo | sha256=%s | src=%s dst=%s | size=%d", h, ev.SrcIP, ev.DestIP, ev.Fileinfo.Size),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				ObservedAt:     ts,
				Links:          links,
			})
		}

		switch strings.ToLower(ev.EventType) {
		case "alert":
			if ev.Alert == nil {
				continue
			}
			sid := strconv.Itoa(ev.Alert.SignatureID)
			ruleID := "SURICATA-ALERT-" + sid
			if ev.Alert.SignatureID == 0 {
				ruleID = "SURICATA-ALERT"
			}
			sev := suricataSeverity(ev.Alert.Severity)
			title := firstNonEmpty(ev.Alert.Signature, "Suricata alert "+sid)
			detail := fmt.Sprintf("category=%s | action=%s | proto=%s | %s:%d -> %s:%d",
				ev.Alert.Category, ev.Alert.Action, ev.Proto, ev.SrcIP, ev.SrcPort, ev.DestIP, ev.DestPort)
			if domain != "" {
				detail += " | domain=" + domain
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
				ObservedAt:     ts,
				Links:          links,
			})
		case "dns", "tls", "http":
			if domain == "" {
				continue
			}
			key := ev.EventType + "\x00" + domain
			if seenDomains[key] {
				continue
			}
			seenDomains[key] = true
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "SURICATA-" + strings.ToUpper(ev.EventType),
				Severity:       "INFO",
				Title:          fmt.Sprintf("Suricata %s %s", strings.ToUpper(ev.EventType), domain),
				Detail:         fmt.Sprintf("proto=%s | %s:%d -> %s:%d", ev.Proto, ev.SrcIP, ev.SrcPort, ev.DestIP, ev.DestPort),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				ObservedAt:     ts,
				Links:          links,
			})
		}
	}
	return delta, scanner.Err()
}

func suricataSeverity(s int) string {
	switch s {
	case 1:
		return "HIGH"
	case 2:
		return "MEDIUM"
	case 3:
		return "LOW"
	default:
		return "INFO"
	}
}

func formatFlowID(v any) string {
	switch t := v.(type) {
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', 0, 64)
	case string:
		return strings.TrimSpace(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return ""
	}
}

func normalizeSuricataTimestamp(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 5 {
		tail := raw[len(raw)-5:]
		if (tail[0] == '+' || tail[0] == '-') && tail[3] != ':' {
			raw = raw[:len(raw)-2] + ":" + raw[len(raw)-2:]
		}
	}
	return raw
}
