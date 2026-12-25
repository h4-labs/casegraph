package adapters

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// ParseVelociraptorJSONL ingests Velociraptor artifact/hunt JSONL rows,
// extracting host, user, process, SHA-256, and remote IP observables while
// scrubbing credentials from command lines.
func ParseVelociraptorJSONL(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	src := resolveSourcePath(pc.TargetPath, pc)
	sha := pc.resolveEvidenceHash(pc.TargetPath, raw)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	row := 0
	for sc.Scan() {
		row++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			continue
		}
		artifact := strField(m, "_Source", "Artifact")
		if artifact == "" {
			continue
		}
		host := strings.ToLower(strField(m, "Fqdn", "Hostname", "ComputerName", "ClientId"))
		user := strings.ToLower(strField(m, "Username", "User", "Account"))
		exe := strField(m, "Exe", "Image", "Binary", "Path")
		hash := strings.ToLower(strField(m, "SHA256", "Sha256", "Hash"))
		remIP := strField(m, "RemoteAddr", "DstIP", "DestIP", "DestinationIp")
		cmd := strField(m, "CommandLine", "Cmdline")
		ts := strField(m, "Timestamp", "EventTime", "timestamp", "CreateTime")

		var links []store.NodeRef
		if host != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "host", Key: host, Label: strField(m, "Fqdn", "Hostname", "ComputerName", "ClientId")})
			links = append(links, store.NodeRef{Kind: "host", Key: host, Role: "host"})
		}
		if user != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "user", Key: user, Label: strField(m, "Username", "User", "Account")})
			links = append(links, store.NodeRef{Kind: "user", Key: user, Role: "user"})
		}
		procKey := strings.ToLower(exe)
		if procKey != "" {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "process", Key: procKey, Label: filepath.Base(strings.ReplaceAll(exe, `\`, "/"))})
			links = append(links, store.NodeRef{Kind: "process", Key: procKey, Role: "process"})
			if host != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "host", SrcKey: host, Rel: "ran_process", DstKind: "process", DstKey: procKey, EvidenceRef: artifact,
				})
			}
		}
		if redact.IsHexSHA256(hash) {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "hash", Key: hash, Label: "sha256:" + hash[:16]})
			links = append(links, store.NodeRef{Kind: "hash", Key: hash, Role: "sha256"})
			if procKey != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "process", SrcKey: procKey, Rel: "has_sha256", DstKind: "hash", DstKey: hash, EvidenceRef: artifact,
				})
			}
		}
		if parsedIP, ok := parseIPOrAddrPort(remIP); ok {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "ip", Key: parsedIP, Label: parsedIP})
			links = append(links, store.NodeRef{Kind: "ip", Key: parsedIP, Role: "remote_ip"})
			if procKey != "" {
				delta.Edges = append(delta.Edges, store.EdgeInput{
					SrcKind: "process", SrcKey: procKey, Rel: "connected_to", DstKind: "ip", DstKey: parsedIP, EvidenceRef: artifact,
				})
			}
		}

		sev := classifyVeloRow(artifact, exe, cmd)
		ruleSlug := strings.ToUpper(strings.NewReplacer(".", "-", "/", "-", " ", "-").Replace(artifact))
		title := fmt.Sprintf("Velociraptor %s", artifact)
		if exe != "" {
			title += " (" + filepath.Base(strings.ReplaceAll(exe, `\`, "/")) + ")"
		}
		detail := fmt.Sprintf("artifact=%s host=%s user=%s", artifact, host, user)
		if cmd != "" {
			detail += " cmd=" + redact.TruncateUTF8(redact.ScrubText(cmd), 240)
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "VELO-" + ruleSlug,
			Severity:       sev,
			Title:          redact.ScrubText(title),
			Detail:         detail,
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      fmt.Sprintf("velo:%s:row:%d", artifact, row),
			ObservedAt:     ts,
			Links:          links,
		})
	}
	if err := sc.Err(); err != nil {
		return delta, err
	}
	return delta, nil
}

func parseIPOrAddrPort(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String(), true
	}
	return "", false
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

var rePSEncoded = regexp.MustCompile(`(?i)(?:^|\s)[-/](?:e|en|enc|encodedcommand)(?:\s|$)`)

func classifyVeloRow(artifact, exe, cmd string) string {
	hay := strings.ToLower(artifact + " " + exe + " " + cmd)
	switch {
	case strings.Contains(hay, "mimikatz") || strings.Contains(hay, "lsass") || strings.Contains(hay, "sekurlsa") || strings.Contains(hay, "procdump"):
		return "CRITICAL"
	case rePSEncoded.MatchString(cmd) || strings.Contains(hay, "frombase64string") || strings.Contains(hay, "certutil -urlcache") ||
		strings.Contains(hay, "vssadmin delete") || strings.Contains(hay, "wevtutil cl") || (strings.Contains(hay, "sqlite") && strings.Contains(hay, "secret")):
		return "HIGH"
	case strings.Contains(hay, "alert") || strings.Contains(hay, "suspicious") || strings.Contains(hay, "detect"):
		return "MEDIUM"
	default:
		return "INFO"
	}
}
