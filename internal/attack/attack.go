package attack

import (
	"regexp"
	"strings"
)

// Technique identifies a MITRE ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

var (
	techCredentialsInFiles = Technique{ID: "T1552.001", Name: "Unsecured Credentials: Credentials In Files", Tactic: "Credential Access"}
	techIndicatorRemoval   = Technique{ID: "T1070", Name: "Indicator Removal", Tactic: "Defense Evasion"}
	techSupplyChain        = Technique{ID: "T1195.002", Name: "Supply Chain Compromise: Compromise Software Supply Chain", Tactic: "Initial Access"}
	techRuntimeHijack      = Technique{ID: "T1574.006", Name: "Hijack Execution Flow: Dynamic Linker / Runtime Env Hijacking", Tactic: "Defense Evasion"}
	techAppProtocolDNS     = Technique{ID: "T1071.004", Name: "Application Layer Protocol: DNS", Tactic: "Command and Control"}
	techAppProtocolWeb     = Technique{ID: "T1071.001", Name: "Application Layer Protocol: Web Protocols", Tactic: "Command and Control"}
	techScripting          = Technique{ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution"}
	techExploitPublic      = Technique{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "Initial Access"}
	reInlineAttackID       = regexp.MustCompile(`(?i)attack:(T\d{4}(?:\.\d{3})?)`)
)

// MapFact maps a casegraph rule ID, title, and detail deterministically to MITRE ATT&CK techniques.
func MapFact(ruleID, title, detail string) []Technique {
	r := strings.ToUpper(strings.TrimSpace(ruleID))
	hay := strings.ToLower(ruleID + " " + title + " " + detail)
	var out []Technique
	seen := map[string]bool{}
	add := func(t Technique) {
		if !seen[t.ID] {
			seen[t.ID] = true
			out = append(out, t)
		}
	}

	// First honor explicit upstream ATT&CK tags (e.g. Hayabusa/Sigma MitreTags).
	for _, m := range reInlineAttackID.FindAllStringSubmatch(detail, -1) {
		tid := strings.ToUpper(m[1])
		add(Technique{ID: tid, Name: tid, Tactic: "Upstream Tag"})
	}

	switch {
	case r == "CORR-001":
		add(techCredentialsInFiles)
	case r == "CORR-002":
		add(techCredentialsInFiles)
		add(techIndicatorRemoval)
	case r == "CORR-003":
		add(techSupplyChain)
		add(techCredentialsInFiles)
	case r == "CORR-004":
		add(techRuntimeHijack)
		add(techScripting)
	case r == "CORR-005":
		add(techAppProtocolWeb)
		add(techAppProtocolDNS)
	case r == "CORR-006":
		add(techSupplyChain)
		add(techCredentialsInFiles)
	case r == "CORR-007":
		add(techSupplyChain)
		add(techCredentialsInFiles)
	case r == "CORR-008":
		add(techAppProtocolWeb)
	case r == "CORR-009":
		add(techSupplyChain)
		add(techExploitPublic)
	case r == "CORR-010":
		add(techAppProtocolDNS)
		add(techAppProtocolWeb)
	case r == "CORR-011":
		add(techAppProtocolWeb)
	case strings.HasPrefix(r, "TRIVY-SECRET-"):
		add(techCredentialsInFiles)
	case strings.HasPrefix(r, "TRIVY-CVE-"), strings.HasPrefix(r, "TRIVY-GHSA-"), strings.HasPrefix(r, "SBOM-VULN-"):
		add(techSupplyChain)
		add(techExploitPublic)
	case strings.HasPrefix(r, "SURICATA-ALERT"):
		add(techAppProtocolWeb)
	case r == "ZEEK-NOTICE":
		add(techAppProtocolWeb)
	case strings.HasPrefix(r, "AGENTIR-"):
		add(techCredentialsInFiles)
		if strings.Contains(hay, "deleted_or_sidecar=true") ||
			strings.Contains(hay, "deleted_sqlite_") ||
			strings.Contains(hay, "deleted_wal_") ||
			strings.Contains(hay, "orphan_wal") ||
			strings.Contains(hay, "rollback_journal") {
			add(techIndicatorRemoval)
		}
	case strings.HasPrefix(r, "SECRET-"):
		add(techCredentialsInFiles)
	case strings.HasPrefix(r, "ZIZMOR-"):
		add(techSupplyChain)
		if strings.Contains(r, "TEMPLATE-INJECTION") {
			add(techScripting)
		}
		if strings.Contains(r, "ARTIPACKED") {
			add(techCredentialsInFiles)
		}
	case strings.HasPrefix(r, "FUSE-CVE-"):
		add(techExploitPublic)
		add(techRuntimeHijack)
	case strings.HasPrefix(r, "FUSE-"):
		add(techRuntimeHijack)
	case strings.HasPrefix(r, "MCP-DIFF-"):
		add(techSupplyChain)
		if strings.Contains(hay, "injection") || strings.Contains(hay, "shell") || strings.Contains(hay, "exec") {
			add(techScripting)
		}
	case r == "NET-DNS":
		add(techAppProtocolDNS)
	case r == "NET-TLS_SNI" || r == "NET-HTTP_HOST":
		add(techAppProtocolWeb)
	case strings.HasPrefix(r, "YARA-"):
		if strings.Contains(hay, "secret") || strings.Contains(hay, "key") || strings.Contains(hay, "token") {
			add(techCredentialsInFiles)
		}
		if strings.Contains(hay, "beacon") || strings.Contains(hay, "c2") {
			add(techAppProtocolWeb)
		}
		if strings.Contains(hay, "electron_run_as_node") || strings.Contains(hay, "node_options") || strings.Contains(hay, "ld_preload") {
			add(techRuntimeHijack)
		}
	case strings.Contains(strings.ToLower(title), "powershell") ||
		strings.Contains(strings.ToLower(title), "cmd.exe") ||
		strings.Contains(strings.ToLower(title), "wscript") ||
		strings.Contains(strings.ToLower(title), "cscript") ||
		strings.Contains(strings.ToLower(title), "mshta"):
		add(techScripting)
	}
	return out
}
