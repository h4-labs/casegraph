package export

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/store"
	"gopkg.in/yaml.v3"
)

type sigmaRule struct {
	Title          string         `yaml:"title"`
	ID             string         `yaml:"id"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	Author         string         `yaml:"author"`
	Date           string         `yaml:"date"`
	Tags           []string       `yaml:"tags,omitempty"`
	Logsource      map[string]any `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	FalsePositives []string       `yaml:"falsepositives"`
	Level          string         `yaml:"level"`
}

func sigmaUUID(key string) string {
	h := sha1.Sum([]byte("casegraph-sigma-v2:" + key))
	h[6] = (h[6] & 0x0f) | 0x50
	h[8] = (h[8] & 0x3f) | 0x80
	hx := hex.EncodeToString(h[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hx[0:8], hx[8:12], hx[12:16], hx[16:20], hx[20:32])
}

// noisyProcessImages lists common OS binaries and interpreters excluded from
// standalone image-name-only Sigma rules to prevent high false-positive rates.
var noisyProcessImages = map[string]bool{
	"svchost.exe": true, "cmd.exe": true, "cmd": true,
	"powershell.exe": true, "pwsh.exe": true, "conhost.exe": true,
	"explorer.exe": true, "rundll32.exe": true, "regsvr32.exe": true,
	"dllhost.exe": true, "lsass.exe": true, "services.exe": true,
	"winlogon.exe": true, "csrss.exe": true, "taskhostw.exe": true,
	"node.exe": true, "python.exe": true, "python3": true,
	"bash": true, "sh": true, "curl": true, "wget": true,
}

var nonRoutableExtra = func() []netip.Prefix {
	cidrs := []string{
		"100.64.0.0/10",
		"192.0.2.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"2001:db8::/32",
		"fec0::/10",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func isPublicRoutableIP(s string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return false
	}
	for _, p := range nonRoutableExtra {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ToSigmaYAML synthesizes multi-document Sigma v2 YAML detection rules strictly
// from verified public/high-signal observables (SHA-256 hashes, domains,
// globally routable IPs, and non-generic process images) linked to non-INFO facts.
func ToSigmaYAML(snap store.Snapshot) ([]byte, error) {
	activeNodes := map[int64]bool{}
	for _, f := range snap.Facts {
		if strings.EqualFold(f.Severity, "INFO") {
			continue
		}
		for _, nid := range f.LinkedNodeIDs {
			activeNodes[nid] = true
		}
	}

	var hashes, domains, ips, procs []string
	skippedPrivateIPs := 0
	seen := map[string]bool{}
	add := func(dst *[]string, v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			*dst = append(*dst, v)
		}
	}
	for _, n := range snap.Nodes {
		if !activeNodes[n.ID] {
			continue
		}
		switch n.Kind {
		case "hash":
			h := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(n.Key, "sha256:"), "SHA256:"))
			if len(h) == 64 && isHex(h) {
				add(&hashes, h)
			}
		case "domain":
			add(&domains, strings.ToLower(n.Key))
		case "ip":
			if isPublicRoutableIP(n.Key) {
				add(&ips, n.Key)
			} else {
				skippedPrivateIPs++
			}
		case "process":
			base := extractProcessBasename(n.Key)
			if len(base) >= 3 && !noisyProcessImages[strings.ToLower(base)] {
				add(&procs, base)
			}
		}
	}
	sort.Strings(hashes)
	sort.Strings(domains)
	sort.Strings(ips)
	sort.Strings(procs)

	date := time.Now().UTC().Format("2006-01-02")
	if snap.Summary.Case.UpdatedAt != "" {
		if t, err := time.Parse(time.RFC3339, snap.Summary.Case.UpdatedAt); err == nil {
			date = t.UTC().Format("2006-01-02")
		}
	}
	caseName := snap.Summary.Case.Name
	if caseName == "" {
		caseName = "casegraph"
	}

	var docs []sigmaRule
	if len(hashes) > 0 {
		vals := make([]string, len(hashes))
		for i, h := range hashes {
			vals[i] = "SHA256=" + h
		}
		docs = append(docs, sigmaRule{
			Title:          "Casegraph Observed File Hashes - " + caseName,
			ID:             sigmaUUID(caseName + ":hashes:" + strings.Join(hashes, ",")),
			Status:         "experimental",
			Description:    "Detects process creation referencing SHA-256 hashes tied to non-informational casegraph findings.",
			Author:         "casegraph",
			Date:           date,
			Tags:           []string{"attack.execution"},
			Logsource:      map[string]any{"category": "process_creation", "product": "windows"},
			Detection:      map[string]any{"selection": map[string]any{"Hashes|contains": vals}, "condition": "selection"},
			FalsePositives: []string{"Legitimate software sharing a hash if an input file was benign"},
			Level:          "high",
		})
	}
	if len(domains) > 0 {
		domainPatterns := make([]string, len(domains))
		for i, d := range domains {
			domainPatterns[i] = "." + strings.TrimPrefix(d, ".")
		}
		docs = append(docs, sigmaRule{
			Title:       "Casegraph Observed Domains - " + caseName,
			ID:          sigmaUUID(caseName + ":domains:" + strings.Join(domains, ",")),
			Status:      "experimental",
			Description: "Detects DNS queries matching exact or subdomain observables linked to non-informational casegraph findings.",
			Author:      "casegraph",
			Date:        date,
			Tags:        []string{"attack.command-and-control", "attack.t1071.004"},
			Logsource:   map[string]any{"category": "dns_query", "product": "windows"},
			Detection: map[string]any{
				"selection_exact": map[string]any{"QueryName": domains},
				"selection_sub":   map[string]any{"QueryName|endswith": domainPatterns},
				"condition":       "selection_exact or selection_sub",
			},
			FalsePositives: []string{"Shared CDN or test domains observed during authorized assessments"},
			Level:          "high",
		})
	}
	if len(ips) > 0 {
		docs = append(docs, sigmaRule{
			Title:          "Casegraph Observed Network IPs - " + caseName,
			ID:             sigmaUUID(caseName + ":ips:" + strings.Join(ips, ",")),
			Status:         "experimental",
			Description:    "Detects outbound network connections matching IP observables linked to non-informational casegraph findings.",
			Author:         "casegraph",
			Date:           date,
			Tags:           []string{"attack.command-and-control", "attack.t1071"},
			Logsource:      map[string]any{"category": "network_connection", "product": "windows"},
			Detection:      map[string]any{"selection": map[string]any{"DestinationIp": ips}, "condition": "selection"},
			FalsePositives: []string{"Cloud load balancers, shared hosting, or authorized test targets"},
			Level:          "medium",
		})
	}
	if len(procs) > 0 {
		ends := make([]string, len(procs))
		for i, p := range procs {
			ends[i] = `\` + p
		}
		docs = append(docs, sigmaRule{
			Title:          "Casegraph Observed Process Images - " + caseName,
			ID:             sigmaUUID(caseName + ":procs:" + strings.Join(procs, ",")),
			Status:         "experimental",
			Description:    "Detects execution of process image names linked to non-informational casegraph findings.",
			Author:         "casegraph",
			Date:           date,
			Tags:           []string{"attack.execution"},
			Logsource:      map[string]any{"category": "process_creation", "product": "windows"},
			Detection:      map[string]any{"selection": map[string]any{"Image|endswith": ends}, "condition": "selection"},
			FalsePositives: []string{"Legitimate administrative or developer binaries matching the same image name"},
			Level:          "medium",
		})
	}

	if len(docs) == 0 {
		return []byte("# No non-INFO hash, domain, IP, or process observables available for Sigma synthesis.\n"), nil
	}

	var b strings.Builder
	if skippedPrivateIPs > 0 {
		fmt.Fprintf(&b, "# Skipped %d non-routable/private IP observable(s) to avoid internal false-positive noise.\n", skippedPrivateIPs)
	}
	for i, d := range docs {
		if i > 0 {
			b.WriteString("---\n")
		}
		out, err := yaml.Marshal(d)
		if err != nil {
			return nil, err
		}
		b.Write(out)
	}
	return []byte(b.String()), nil
}

func extractProcessBasename(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var exe string
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			exe = s[1 : 1+end]
		} else {
			exe = s[1:]
		}
	} else if idx := strings.IndexAny(s, " \t\r\n"); idx >= 0 {
		exe = s[:idx]
	} else {
		exe = s
	}
	return filepath.Base(strings.ReplaceAll(exe, `\`, "/"))
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
