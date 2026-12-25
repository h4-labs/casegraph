package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

type nucleiRecord struct {
	TemplateID string `json:"template-id"`
	Template   string `json:"template"`
	Type       string `json:"type"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched-at"`
	IP         string `json:"ip"`
	Timestamp  string `json:"timestamp"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
	} `json:"info"`
	ExtractedResults []string `json:"extracted-results"`
}

// ParseNucleiJSONL ingests ProjectDiscovery Nuclei JSONL (-jsonl) findings,
// linking template exposures to normalized domain/IP observables while scrubbing
// any extracted secrets from text fields.
func ParseNucleiJSONL(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec nucleiRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		if rec.TemplateID == "" || rec.Info.Name == "" {
			continue
		}
		var links []store.NodeRef
		hostVal := extractNucleiHost(firstNonEmpty(rec.Host, rec.MatchedAt))
		if hostVal != "" {
			if _, perr := netip.ParseAddr(hostVal); perr == nil {
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: hostVal, Label: hostVal})
				links = append(links, store.NodeRef{Kind: "ip", Key: hostVal, Role: "target"})
			} else {
				d := strings.ToLower(hostVal)
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "domain", Key: d, Label: d})
				links = append(links, store.NodeRef{Kind: "domain", Key: d, Role: "target"})
			}
		}
		ipVal := strings.TrimSpace(rec.IP)
		if _, perr := netip.ParseAddr(ipVal); perr == nil {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: ipVal, Label: ipVal})
			links = append(links, store.NodeRef{Kind: "ip", Key: ipVal, Role: "resolved_ip"})
			if hostVal != "" && hostVal != ipVal {
				if _, perr2 := netip.ParseAddr(hostVal); perr2 != nil {
					delta.Edges = append(delta.Edges, store.EdgeInput{
						SrcKind: "domain", SrcKey: strings.ToLower(hostVal), Rel: "resolves_to", DstKind: "ip", DstKey: ipVal, EvidenceRef: rec.TemplateID,
					})
				}
			}
		}
		detail := fmt.Sprintf("matched=%s | type=%s | tags=%s", redact.ScrubText(rec.MatchedAt), rec.Type, strings.Join(rec.Info.Tags, ","))
		if len(rec.ExtractedResults) > 0 {
			detail += fmt.Sprintf(" | extracted_count=%d", len(rec.ExtractedResults))
		}
		sev := normalizeTrivySev(rec.Info.Severity)
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "NUCLEI-" + strings.ToUpper(strings.ReplaceAll(rec.TemplateID, " ", "-")),
			Severity:       sev,
			Title:          redact.ScrubText(rec.Info.Name),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      fmt.Sprintf("nuclei:%s:line:%d", rec.TemplateID, lineNo),
			ObservedAt:     strings.TrimSpace(rec.Timestamp),
			Links:          links,
		})
	}
	if err := sc.Err(); err != nil {
		return delta, err
	}
	return delta, nil
}

func extractNucleiHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}
