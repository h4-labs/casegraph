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
	techCloudMetadata      = Technique{ID: "T1552.005", Name: "Unsecured Credentials: Cloud Instance Metadata API", Tactic: "Credential Access"}
	techObfuscation        = Technique{ID: "T1027", Name: "Obfuscated Files or Information", Tactic: "Defense Evasion"}
	techEventTriggered     = Technique{ID: "T1546", Name: "Event Triggered Execution", Tactic: "Persistence"}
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
		add(Technique{ID: tid, Name: tid, Tactic: inferTacticByID(tid)})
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
	case r == "CORR-012":
		add(techIndicatorRemoval)
		add(techAppProtocolWeb)
	case r == "CORR-013":
		add(techExploitPublic)
		add(techAppProtocolWeb)
	case r == "CORR-014":
		add(techSupplyChain)
		add(techExploitPublic)
	case r == "CORR-015":
		add(techRuntimeHijack)
		add(techScripting)
	case r == "CORR-016":
		add(techSupplyChain)
		add(techExploitPublic)
	case r == "CORR-017":
		add(techCredentialsInFiles)
	case r == "CORR-018":
		add(Technique{ID: "T1609", Name: "Container Administration Command", Tactic: "Execution"})
		add(techAppProtocolWeb)
	case r == "CORR-019":
		add(techSupplyChain)
		add(techExploitPublic)
	case r == "CORR-020":
		add(techObfuscation)
		add(techScripting)
		add(techEventTriggered)
	case r == "CORR-021":
		add(techCloudMetadata)
		add(techExploitPublic)
	case strings.HasPrefix(r, "AGENTIR-RULES-BACKDOOR-"), strings.HasPrefix(r, "AGENTIR-HOOK-"):
		add(techEventTriggered)
		add(techScripting)
		if strings.Contains(hay, "unicode") || strings.Contains(hay, "tag") || strings.Contains(hay, "bidi") || strings.Contains(hay, "invisible") {
			add(techObfuscation)
		}
	case strings.HasPrefix(r, "AGENTIR-UNICODE-"):
		add(techObfuscation)
	case strings.HasPrefix(r, "RECON-WIRE-SSRF-"), strings.HasPrefix(r, "MCP-ARG-SSRF-"), r == "MCP-AUDIT-009", r == "MCP-DIFF-011":
		add(techCloudMetadata)
	case strings.HasPrefix(r, "RECON-WIRE-UNICODE-"), strings.HasPrefix(r, "MCP-RESP-UNI-"):
		add(techObfuscation)
	case strings.HasPrefix(r, "RECON-"):
		add(techIndicatorRemoval)
	case strings.HasPrefix(r, "BT-FUSE-CVE-"):
		add(techExploitPublic)
		add(techRuntimeHijack)
	case strings.HasPrefix(r, "BT-FUSE-"):
		add(techRuntimeHijack)
	case strings.HasPrefix(r, "BT-SIGN-002"):
		add(techRuntimeHijack)
	case strings.HasPrefix(r, "BT-SIGN-"):
		add(Technique{ID: "T1553.002", Name: "Subvert Trust Controls: Code Signing", Tactic: "Defense Evasion"})
	case strings.HasPrefix(r, "BT-2LAYER-"):
		add(techRuntimeHijack)
		add(techScripting)
	case strings.HasPrefix(r, "BT-CVE-"):
		add(techSupplyChain)
		add(techExploitPublic)
	case strings.HasPrefix(r, "BT-ELECTRON-"), strings.HasPrefix(r, "BT-IPC-"), strings.HasPrefix(r, "BT-TAINT-"):
		add(techScripting)
	case strings.HasPrefix(r, "CLOUDTRAIL-"):
		switch {
		case strings.Contains(r, "STOPLOGGING"), strings.Contains(r, "DELETETRAIL"), strings.Contains(r, "DELETEFLOWLOGS"), strings.Contains(r, "DELETEDETECTOR"):
			add(techIndicatorRemoval)
		case strings.Contains(r, "CREATEACCESSKEY"), strings.Contains(r, "ATTACH"), strings.Contains(r, "PUTUSERPOLICY"), strings.Contains(r, "PUTROLEPOLICY"), strings.Contains(r, "LOGINPROFILE"):
			add(Technique{ID: "T1098", Name: "Account Manipulation", Tactic: "Persistence"})
		case strings.Contains(r, "GETSECRETVALUE"), strings.Contains(r, "GETPARAMETER"):
			add(techCredentialsInFiles)
		case strings.Contains(r, "CONSOLELOGIN"), strings.Contains(r, "ASSUMEROLE"):
			add(Technique{ID: "T1078.004", Name: "Valid Accounts: Cloud Accounts", Tactic: "Initial Access"})
		}
	case strings.HasPrefix(r, "NUCLEI-"):
		add(techExploitPublic)
	case strings.HasPrefix(r, "OSV-"), strings.HasPrefix(r, "GRYPE-"):
		add(techSupplyChain)
		add(techExploitPublic)
	case strings.HasPrefix(r, "K8S-AUDIT-"):
		switch {
		case strings.Contains(r, "POD-EXEC"):
			add(Technique{ID: "T1609", Name: "Exec Into Container", Tactic: "Execution"})
		case strings.Contains(r, "SECRET-ACCESS"):
			add(Technique{ID: "T1552.007", Name: "Unsecured Credentials: Container API", Tactic: "Credential Access"})
		case strings.Contains(r, "RBAC-ESCALATION"):
			add(Technique{ID: "T1098", Name: "Account Manipulation", Tactic: "Persistence"})
		case strings.Contains(r, "TOKEN-REQUEST"):
			add(Technique{ID: "T1528", Name: "Steal Application Access Token", Tactic: "Credential Access"})
		case strings.Contains(r, "PRIVILEGED-POD"):
			add(Technique{ID: "T1611", Name: "Escape to Host", Tactic: "Privilege Escalation"})
		case strings.Contains(r, "IMPERSONATE"):
			add(Technique{ID: "T1078", Name: "Valid Accounts", Tactic: "Privilege Escalation"})
		case strings.Contains(r, "WEBHOOK-TAMPER"):
			add(techIndicatorRemoval)
		}
	case strings.HasPrefix(r, "VELO-"):
		if strings.Contains(hay, "mimikatz") || strings.Contains(hay, "lsass") || strings.Contains(hay, "sekurlsa") {
			add(Technique{ID: "T1003.001", Name: "OS Credential Dumping: LSASS Memory", Tactic: "Credential Access"})
		}
		if strings.Contains(hay, "-enc") || strings.Contains(hay, "frombase64string") {
			add(techScripting)
		}
		if strings.Contains(hay, "wevtutil cl") || strings.Contains(hay, "vssadmin delete") {
			add(techIndicatorRemoval)
		}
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
	case strings.HasPrefix(r, "SIGN-MAC-003"):
		add(techRuntimeHijack)
	case strings.HasPrefix(r, "SIGN-MAC-004"):
		if strings.Contains(hay, "entitlement") || strings.Contains(hay, "disable-library-validation") || strings.Contains(hay, "dyld") || strings.Contains(hay, "debugger") || strings.Contains(hay, "get-task-allow") {
			add(techRuntimeHijack)
		} else {
			add(Technique{ID: "T1553.002", Name: "Subvert Trust Controls: Code Signing", Tactic: "Defense Evasion"})
		}
	case strings.HasPrefix(r, "SIGN-"):
		add(Technique{ID: "T1553.002", Name: "Subvert Trust Controls: Code Signing", Tactic: "Defense Evasion"})
	case strings.HasPrefix(r, "MCP-DIFF-"), strings.HasPrefix(r, "MCP-AUDIT-"):
		add(techSupplyChain)
		if strings.Contains(hay, "injection") || strings.Contains(hay, "shell") || strings.Contains(hay, "exec") {
			add(techScripting)
		}
		if strings.Contains(hay, "unicode") || strings.Contains(hay, "bidi") || strings.Contains(hay, "hidden") || strings.Contains(hay, "tag-plane") {
			add(techObfuscation)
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

func inferTacticByID(tid string) string {
	base := tid
	if idx := strings.IndexByte(tid, '.'); idx > 0 {
		base = tid[:idx]
	}
	switch base {
	case "T1190", "T1195", "T1078", "T1566", "T1133":
		return "Initial Access"
	case "T1059", "T1204", "T1106", "T1053", "T1047", "T1569":
		return "Execution"
	case "T1098", "T1136", "T1543", "T1547", "T1546", "T1505", "T1574":
		return "Persistence"
	case "T1548", "T1134":
		return "Privilege Escalation"
	case "T1070", "T1055", "T1562", "T1112", "T1027", "T1036", "T1218", "T1140", "T1564":
		return "Defense Evasion"
	case "T1003", "T1552", "T1555", "T1558", "T1110":
		return "Credential Access"
	case "T1082", "T1083", "T1057", "T1016", "T1049", "T1069", "T1087":
		return "Discovery"
	case "T1021", "T1570", "T1563":
		return "Lateral Movement"
	case "T1071", "T1105", "T1095", "T1573", "T1572":
		return "Command and Control"
	case "T1041", "T1567", "T1048":
		return "Exfiltration"
	case "T1486", "T1490", "T1489":
		return "Impact"
	default:
		return "Upstream Tag"
	}
}
