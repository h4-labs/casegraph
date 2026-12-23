package adapters

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
)

// ParseTSharkTSV parses tab-delimited output produced by:
//
//	tshark -r <pcap> -T fields -E header=n -E separator=/t -E occurrence=f \
//	  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst \
//	  -e ipv6.src -e ipv6.dst -e dns.qry.name \
//	  -e tls.handshake.extensions_server_name -e http.host -e http.request.uri
func ParseTSharkTSV(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(bytes.TrimSpace(raw)) == 0 {
		return delta, nil
	}
	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)
	delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})

	seenDomains := map[string]bool{}
	seenFlows := map[string]bool{}
	const maxFlows = 500
	flowCount := 0

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		for len(cols) < 10 {
			cols = append(cols, "")
		}
		frame := strings.TrimSpace(cols[0])
		observedAt := parseEpochRFC3339(cols[1])
		srcIP := firstNonEmpty(cols[2], cols[4])
		dstIP := firstNonEmpty(cols[3], cols[5])
		dnsName := strings.ToLower(strings.TrimSpace(cols[6]))
		sni := strings.ToLower(strings.TrimSpace(cols[7]))
		httpHost := strings.ToLower(strings.TrimSpace(cols[8]))
		if frame == "" {
			continue
		}

		if isValidIP(srcIP) {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: srcIP, Label: srcIP})
		}
		if isValidIP(dstIP) {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: dstIP, Label: dstIP})
		}
		if isValidIP(srcIP) && isValidIP(dstIP) && flowCount < maxFlows {
			fk := srcIP + "->" + dstIP
			if !seenFlows[fk] {
				seenFlows[fk] = true
				flowCount++
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: srcIP, Rel: "communicated_with",
					DstKind: "ip", DstKey: dstIP, EvidenceRef: "frame:" + frame,
				})
			}
		}

		for _, pair := range []struct{ proto, dom string }{
			{"dns", dnsName},
			{"tls_sni", sni},
			{"http_host", httpHost},
		} {
			if pair.dom == "" {
				continue
			}
			domKey := pair.dom
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "domain", Key: domKey, Label: domKey})
			if isValidIP(srcIP) {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "ip", SrcKey: srcIP, Rel: "queried_" + pair.proto,
					DstKind: "domain", DstKey: domKey, EvidenceRef: "frame:" + frame,
				})
			}
			if !seenDomains[pair.proto+":"+domKey] {
				seenDomains[pair.proto+":"+domKey] = true
				delta.Facts = append(delta.Facts, store.FactInput{
					HypothesisID:   pc.HypothesisID,
					RuleID:         "NET-" + strings.ToUpper(pair.proto),
					Severity:       "INFO",
					Title:          fmt.Sprintf("%s observed: %s", strings.ToUpper(pair.proto), domKey),
					Detail:         fmt.Sprintf("frame=%s src=%s dst=%s", frame, srcIP, dstIP),
					SourcePath:     src,
					EvidenceSHA256: sha,
					AnchorRef:      "frame:" + frame,
					ObservedAt:     observedAt,
					Links: []store.NodeRef{
						{Kind: "file", Key: src, Role: "pcap"},
						{Kind: "domain", Key: domKey, Role: "observable"},
					},
				})
			}
		}
	}
	return delta, sc.Err()
}

func isValidIP(s string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil
}

func parseEpochRFC3339(raw string) string {
	f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || f <= 0 {
		return ""
	}
	sec := int64(f)
	nsec := int64((f - float64(sec)) * 1e9)
	return time.Unix(sec, nsec).UTC().Format(time.RFC3339)
}
