package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// ParseZeekJSONL parses Zeek JSONL logs (conn, dns, http, ssl/tls, notice, files)
// by auto-detecting record shapes from standard Zeek field names.
func ParseZeekJSONL(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	seen := map[string]bool{}
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}

		uid := zeekStr(rec, "uid")
		if uid == "" {
			uid = zeekStr(rec, "fuid")
		}
		if uid == "" {
			uid = strconv.Itoa(lineNo)
		}
		ts := zeekTimestamp(rec["ts"])
		origH := firstNonEmpty(zeekStr(rec, "id.orig_h"), zeekStr(rec, "src"))
		respH := firstNonEmpty(zeekStr(rec, "id.resp_h"), zeekStr(rec, "dst"))
		if origH == "" {
			if tx := zeekStringSlice(rec["tx_hosts"]); len(tx) > 0 {
				origH = tx[0]
			}
		}
		if respH == "" {
			if rx := zeekStringSlice(rec["rx_hosts"]); len(rx) > 0 {
				respH = rx[0]
			}
		}

		var links []store.NodeRef
		addNode := func(kind, key, label, role string) {
			key = strings.TrimSpace(key)
			if key == "" {
				return
			}
			delta.Nodes = append(delta.Nodes, store.Node{Kind: kind, Key: key, Label: label})
			links = append(links, store.NodeRef{Kind: kind, Key: key, Role: role})
		}

		addNode("ip", origH, origH, "orig_h")
		addNode("ip", respH, respH, "resp_h")
		if origH != "" && respH != "" {
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "ip", SrcKey: origH, Rel: "connected_to",
				DstKind: "ip", DstKey: respH, EvidenceRef: "zeek:" + uid,
			})
		}

		// Notice log
		if note := zeekStr(rec, "note"); note != "" {
			msg := zeekStr(rec, "msg")
			sub := zeekStr(rec, "sub")
			sev := "MEDIUM"
			nl := strings.ToLower(note)
			if strings.Contains(nl, "attack") || strings.Contains(nl, "c2") || strings.Contains(nl, "malware") || strings.Contains(nl, "exfil") || strings.Contains(nl, "exploit") {
				sev = "HIGH"
			}
			anchor := fmt.Sprintf("zeek:notice:%s:%s", uid, note)
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "ZEEK-NOTICE",
				Severity:       sev,
				Title:          redact.ScrubText(firstNonEmpty(note, "Zeek Notice")),
				Detail:         redact.ScrubText(strings.TrimSpace(msg + " " + sub)),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      anchor,
				ObservedAt:     ts,
				Links:          links,
			})
			continue
		}

		// Files log (sha256)
		if fhash := strings.ToLower(zeekStr(rec, "sha256")); redact.IsHexSHA256(fhash) {
			addNode("hash", fhash, fhash[:12], "sha256")
			if origH != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: origH, Rel: "served_hash",
					DstKind: "hash", DstKey: fhash, EvidenceRef: "zeek:files:" + uid,
				})
			}
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID:   pc.HypothesisID,
				RuleID:         "ZEEK-FILES",
				Severity:       "INFO",
				Title:          fmt.Sprintf("Zeek file hash %s", fhash[:12]),
				Detail:         redact.ScrubText(fmt.Sprintf("mime=%s | orig=%s resp=%s | filename=%s", zeekStr(rec, "mime_type"), origH, respH, zeekStr(rec, "filename"))),
				SourcePath:     src,
				EvidenceSHA256: sha,
				AnchorRef:      fmt.Sprintf("zeek:files:%s", uid),
				ObservedAt:     ts,
				Links:          links,
			})
			continue
		}

		// DNS / TLS / HTTP
		if q := strings.ToLower(strings.TrimSuffix(zeekStr(rec, "query"), ".")); q != "" {
			addNode("domain", q, q, "domain")
			if origH != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: origH, Rel: "queried_domain",
					DstKind: "domain", DstKey: q, EvidenceRef: "zeek:dns:" + uid,
				})
			}
			if !seen["dns\x00"+q] {
				seen["dns\x00"+q] = true
				delta.Facts = append(delta.Facts, store.FactInput{
					HypothesisID:   pc.HypothesisID,
					RuleID:         "ZEEK-DNS",
					Severity:       "INFO",
					Title:          "Zeek DNS query " + q,
					Detail:         fmt.Sprintf("%s -> %s | qtype=%s | rcode=%s", origH, respH, zeekStr(rec, "qtype_name"), zeekStr(rec, "rcode_name")),
					SourcePath:     src,
					EvidenceSHA256: sha,
					AnchorRef:      fmt.Sprintf("zeek:dns:%s", uid),
					ObservedAt:     ts,
					Links:          links,
				})
			}
			continue
		}

		if sni := strings.ToLower(strings.TrimSuffix(zeekStr(rec, "server_name"), ".")); sni != "" {
			addNode("domain", sni, sni, "domain")
			if origH != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: origH, Rel: "tls_sni",
					DstKind: "domain", DstKey: sni, EvidenceRef: "zeek:ssl:" + uid,
				})
			}
			if !seen["ssl\x00"+sni] {
				seen["ssl\x00"+sni] = true
				delta.Facts = append(delta.Facts, store.FactInput{
					HypothesisID:   pc.HypothesisID,
					RuleID:         "ZEEK-TLS",
					Severity:       "INFO",
					Title:          "Zeek TLS SNI " + sni,
					Detail:         fmt.Sprintf("%s -> %s | version=%s", origH, respH, zeekStr(rec, "version")),
					SourcePath:     src,
					EvidenceSHA256: sha,
					AnchorRef:      fmt.Sprintf("zeek:ssl:%s", uid),
					ObservedAt:     ts,
					Links:          links,
				})
			}
			continue
		}

		if host := strings.ToLower(zeekStr(rec, "host")); host != "" {
			addNode("domain", host, host, "domain")
			if origH != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: origH, Rel: "http_host",
					DstKind: "domain", DstKey: host, EvidenceRef: "zeek:http:" + uid,
				})
			}
			if !seen["http\x00"+host] {
				seen["http\x00"+host] = true
				delta.Facts = append(delta.Facts, store.FactInput{
					HypothesisID:   pc.HypothesisID,
					RuleID:         "ZEEK-HTTP",
					Severity:       "INFO",
					Title:          "Zeek HTTP host " + host,
					Detail:         redact.ScrubText(fmt.Sprintf("%s %s%s -> %s", zeekStr(rec, "method"), host, zeekStr(rec, "uri"), respH)),
					SourcePath:     src,
					EvidenceSHA256: sha,
					AnchorRef:      fmt.Sprintf("zeek:http:%s", uid),
					ObservedAt:     ts,
					Links:          links,
				})
			}
		}
	}
	return delta, scanner.Err()
}

func zeekStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func zeekStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func zeekTimestamp(v any) string {
	switch t := v.(type) {
	case float64:
		if t <= 0 || math.IsNaN(t) || math.IsInf(t, 0) {
			return ""
		}
		sec, frac := math.Modf(t)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC().Format(time.RFC3339Nano)
	case string:
		return strings.TrimSpace(t)
	default:
		return ""
	}
}
