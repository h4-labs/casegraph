package sniff

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
)

// Result classifies a discovered file by content signature rather than filename alone.
type Result struct {
	Kind     string // report | evidence | unknown
	ParserID string // set when Kind == "report"
	Format   string // human-readable detected format
	Reason   string
}

// Detect classifies a file path and its leading content bytes (up to 64 KiB recommended).
func Detect(path string, head []byte) Result {
	ext := strings.ToLower(filepath.Ext(path))
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) == 0 {
		return Result{Kind: "unknown", Format: "empty"}
	}

	// Binary magic signatures first (never misparse EVTX/PCAP/SQLite/ASAR as text).
	if bytes.HasPrefix(head, []byte("ElfFile\x00")) || ext == ".evtx" {
		return Result{Kind: "evidence", Format: "evtx", Reason: "Windows Event Log magic/extension"}
	}
	if len(head) >= 4 && (bytes.HasPrefix(head, []byte{0xd4, 0xc3, 0xb2, 0xa1}) ||
		bytes.HasPrefix(head, []byte{0xa1, 0xb2, 0xc3, 0xd4}) ||
		bytes.HasPrefix(head, []byte{0x0a, 0x0d, 0x0d, 0x0a})) {
		return Result{Kind: "evidence", Format: "pcap", Reason: "PCAP/PCAPNG magic header"}
	}
	if bytes.HasPrefix(head, []byte("SQLite format 3\x00")) {
		return Result{Kind: "evidence", Format: "sqlite", Reason: "SQLite3 magic header"}
	}
	if strings.EqualFold(filepath.Base(path), "app.asar") {
		return Result{Kind: "evidence", Format: "asar", Reason: "Electron ASAR archive"}
	}
	slashLow := strings.ToLower(filepath.ToSlash(path))
	if (strings.HasPrefix(slashLow, ".github/workflows/") || strings.Contains(slashLow, "/.github/workflows/")) && (ext == ".yml" || ext == ".yaml") {
		return Result{Kind: "evidence", Format: "workflow", Reason: "GitHub Actions workflow"}
	}

	// Whole-document JSON sniffing.
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if r := sniffJSON(trimmed); r.Kind != "" {
			return r
		}
	}

	// JSONL / NDJSON line-by-line sniffing (inspect first 8 non-empty non-comment lines).
	if r := sniffJSONL(trimmed); r.Kind != "" {
		return r
	}

	// YARA "-r -m -s" text output: rule header followed by optional 0xN:$id: lines.
	if sniffYARA(trimmed) {
		return Result{Kind: "report", ParserID: "yara", Format: "yara-text", Reason: "YARA rule hit header"}
	}

	// TShark TSV output: 10 tab-separated columns starting with integer frame number + float epoch.
	if sniffTSharkTSV(trimmed) {
		return Result{Kind: "report", ParserID: "tshark-tsv", Format: "tshark-tsv", Reason: "TShark 10-column TSV"}
	}

	return Result{Kind: "unknown", Format: "other"}
}

func sniffJSON(raw []byte) Result {
	// Prefix match for large truncated JSON envelopes (e.g., bundletrace reports > 64 KiB).
	prefix := raw
	if len(prefix) > 4096 {
		prefix = prefix[:4096]
	}
	pstr := string(prefix)
	if strings.Contains(pstr, `"schema_version"`) &&
		strings.Contains(pstr, `"artifact_kind"`) &&
		(strings.Contains(pstr, `"name": "bundletrace"`) || strings.Contains(pstr, `"name":"bundletrace"`)) {
		return Result{Kind: "report", ParserID: "bundletrace-json", Format: "bundletrace-json", Reason: "bundletrace JSON envelope prefix"}
	}
	if strings.Contains(pstr, `"spdxVersion"`) && strings.Contains(pstr, `"SPDX-`) {
		return Result{Kind: "report", ParserID: "spdx-json", Format: "spdx-json", Reason: "SPDX JSON spdxVersion prefix"}
	}

	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil && obj != nil {
		// SARIF 2.1.0
		if ver, ok := obj["version"].(string); ok && strings.HasPrefix(ver, "2.1") {
			if _, hasRuns := obj["runs"]; hasRuns {
				return Result{Kind: "report", ParserID: "sarif", Format: "sarif-2.1.0", Reason: "SARIF version + runs"}
			}
		}
		if schema, ok := obj["$schema"].(string); ok && strings.Contains(strings.ToLower(schema), "sarif") {
			return Result{Kind: "report", ParserID: "sarif", Format: "sarif-2.1.0", Reason: "SARIF $schema"}
		}
		// CycloneDX SBOM
		if bf, ok := obj["bomFormat"].(string); ok && strings.EqualFold(bf, "CycloneDX") {
			return Result{Kind: "report", ParserID: "cyclonedx-json", Format: "cyclonedx-json", Reason: "bomFormat=CycloneDX"}
		}
		// SPDX 2.2/2.3 JSON SBOM
		if sv, ok := obj["spdxVersion"].(string); ok && strings.HasPrefix(strings.ToUpper(sv), "SPDX-") {
			if hasAnyKey(obj, "packages", "SPDXID") {
				return Result{Kind: "report", ParserID: "spdx-json", Format: "spdx-json", Reason: "spdxVersion=SPDX-*"}
			}
		}
		// Anchore Grype JSON
		if _, hasMatches := obj["matches"].([]any); hasMatches {
			if desc, ok := obj["descriptor"].(map[string]any); ok {
				if name, _ := desc["name"].(string); strings.EqualFold(name, "grype") {
					return Result{Kind: "report", ParserID: "grype-json", Format: "grype-json", Reason: "Grype matches + descriptor.name=grype"}
				}
			}
			if _, hasDistro := obj["distro"]; hasDistro {
				if _, hasSrc := obj["source"]; hasSrc {
					return Result{Kind: "report", ParserID: "grype-json", Format: "grype-json", Reason: "Grype matches + distro + source"}
				}
			}
		}
		// Kubernetes audit.k8s.io EventList or single Event JSON
		if av, ok := obj["apiVersion"].(string); ok && strings.HasPrefix(strings.ToLower(av), "audit.k8s.io/") {
			if kind, _ := obj["kind"].(string); strings.EqualFold(kind, "EventList") || strings.EqualFold(kind, "Event") {
				return Result{Kind: "report", ParserID: "k8s-audit-jsonl", Format: "k8s-audit-jsonl", Reason: "Kubernetes audit.k8s.io JSON"}
			}
		}
		// AWS CloudTrail Records[] JSON envelope
		if recs, ok := obj["Records"].([]any); ok && len(recs) > 0 {
			if m, ok := recs[0].(map[string]any); ok {
				if _, hasES := m["eventSource"]; hasES {
					if _, hasEN := m["eventName"]; hasEN {
						return Result{Kind: "report", ParserID: "cloudtrail-json", Format: "cloudtrail-json", Reason: "CloudTrail Records[] eventSource + eventName"}
					}
				}
			}
		}
		// Google osv-scanner JSON
		if resArr, ok := obj["results"].([]any); ok && len(resArr) > 0 {
			if m, ok := resArr[0].(map[string]any); ok {
				if _, hasPkgs := m["packages"]; hasPkgs {
					if _, hasSrc := m["source"]; hasSrc {
						return Result{Kind: "report", ParserID: "osv-json", Format: "osv-json", Reason: "osv-scanner results[].source + packages"}
					}
				}
			}
		}
		// Trivy native JSON
		if _, hasRes := obj["Results"]; hasRes {
			if _, hasArt := obj["ArtifactName"]; hasArt {
				return Result{Kind: "report", ParserID: "trivy-json", Format: "trivy-json", Reason: "Trivy ArtifactName + Results"}
			}
			if _, hasSV := obj["SchemaVersion"]; hasSV {
				return Result{Kind: "report", ParserID: "trivy-json", Format: "trivy-json", Reason: "Trivy SchemaVersion + Results"}
			}
		}
		// bundletrace JSON (check before Betterleaks v2 since both emit schema_version + findings).
		if toolMap, ok := obj["tool"].(map[string]any); ok {
			if name, _ := toolMap["name"].(string); strings.EqualFold(name, "bundletrace") {
				return Result{Kind: "report", ParserID: "bundletrace-json", Format: "bundletrace-json", Reason: "bundletrace tool.name + findings"}
			}
		}
		if _, hasAK := obj["artifact_kind"]; hasAK {
			if _, hasF := obj["findings"]; hasF {
				return Result{Kind: "report", ParserID: "bundletrace-json", Format: "bundletrace-json", Reason: "bundletrace artifact_kind + findings"}
			}
		}
		// Betterleaks v2 JSON
		if _, hasSV := obj["schema_version"]; hasSV {
			if _, hasF := obj["findings"]; hasF {
				return Result{Kind: "report", ParserID: "secretscan", Format: "betterleaks-v2", Reason: "Betterleaks schema_version + findings"}
			}
		}
		// agentir leakcheck JSON
		if _, hasExp := obj["exposures"]; hasExp {
			if hasAnyKey(obj, "rulesLoaded", "rootPath") {
				return Result{Kind: "report", ParserID: "agentir-leakcheck", Format: "agentir-leakcheck", Reason: "agentir exposures + rulesLoaded/rootPath"}
			}
		}
		// agentir reconcile JSON
		if _, hasDisc := obj["discrepancies"]; hasDisc {
			if _, hasWT := obj["wireEventsTotal"]; hasWT {
				return Result{Kind: "report", ParserID: "agentir-case", Format: "agentir-reconcile", Reason: "agentir reconcile discrepancies + wireEventsTotal"}
			}
		}
		// agentir collect JSON (CaseReport) — check before generic mcp-diff envelopes.
		if _, hasFinds := obj["findings"]; hasFinds {
			if hasAnyKey(obj, "recordsTotal", "carvedDeletedCount", "sealedArtifacts", "fileManifest") {
				return Result{Kind: "report", ParserID: "agentir-case", Format: "agentir-case", Reason: "agentir collect findings + recordsTotal/sealedArtifacts"}
			}
		}
		// asar-census / mcp-diff JSON
		if _, hasFinds := obj["findings"]; hasFinds {
			if _, hasT := obj["target"]; hasT {
				return Result{Kind: "report", ParserID: "asar-census", Format: "asar-census", Reason: "asar-census target + findings"}
			}
			if hasAnyKey(obj, "summary", "before", "afterSource") {
				return Result{Kind: "report", ParserID: "mcp-diff", Format: "mcp-diff", Reason: "mcp-diff envelope + findings"}
			}
		}
		// Fallback for single-object mcp-diff (diff or audit)
		if arr, ok := obj["findings"].([]any); ok && len(arr) > 0 {
			if m, ok := arr[0].(map[string]any); ok {
				id, _ := m["id"].(string)
				rid, _ := m["ruleId"].(string)
				idU, ridU := strings.ToUpper(id), strings.ToUpper(rid)
				if strings.HasPrefix(idU, "MCP-DIFF-") || strings.HasPrefix(ridU, "MCP-DIFF-") ||
					strings.HasPrefix(idU, "MCP-AUDIT-") || strings.HasPrefix(ridU, "MCP-AUDIT-") {
					return Result{Kind: "report", ParserID: "mcp-diff", Format: "mcp-diff", Reason: "MCP-DIFF/MCP-AUDIT finding ID"}
				}
			}
		}
		return Result{}
	}

	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		first := arr[0]
		if _, hasIdent := first["ident"]; hasIdent {
			if _, hasLocs := first["locations"]; hasLocs {
				return Result{Kind: "report", ParserID: "zizmor", Format: "zizmor-json", Reason: "zizmor ident + locations array"}
			}
		}
		if _, hasRule := first["RuleID"]; hasRule {
			if _, hasFile := first["File"]; hasFile {
				return Result{Kind: "report", ParserID: "secretscan", Format: "gitleaks-v8", Reason: "gitleaks RuleID + File array"}
			}
		}
	}
	return Result{}
}

func sniffJSONL(raw []byte) Result {
	lines := bytes.Split(raw, []byte("\n"))
	checked := 0
	for _, bl := range lines {
		line := bytes.TrimSpace(bl)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] != '{' {
			return Result{}
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			return Result{}
		}
		checked++
		if _, ok := m["RuleTitle"]; ok {
			if _, ok2 := m["Level"]; ok2 {
				return Result{Kind: "report", ParserID: "hayabusa", Format: "hayabusa-jsonl", Reason: "Hayabusa RuleTitle + Level"}
			}
		}
		if _, ok := m["event_type"]; ok {
			if _, ok2 := m["timestamp"]; ok2 {
				return Result{Kind: "report", ParserID: "suricata-eve", Format: "suricata-eve", Reason: "Suricata event_type + timestamp"}
			}
		}
		if cu, ok := m["class_uid"].(float64); ok && int(cu) == 2004 {
			return Result{Kind: "report", ParserID: "ocsf-jsonl", Format: "ocsf-1.3-2004", Reason: "OCSF class_uid=2004"}
		}
		if _, hasTS := m["ts"]; hasTS {
			if hasAnyKey(m, "id.orig_h", "uid", "fuid", "query", "note", "server_name") {
				return Result{Kind: "report", ParserID: "zeek-jsonl", Format: "zeek-jsonl", Reason: "Zeek ts + protocol keys"}
			}
		}
		// ProjectDiscovery Nuclei JSONL
		if _, hasTID := m["template-id"]; hasTID {
			if _, hasInfo := m["info"]; hasInfo {
				return Result{Kind: "report", ParserID: "nuclei-jsonl", Format: "nuclei-jsonl", Reason: "Nuclei template-id + info"}
			}
		}
		// AWS CloudTrail JSONL
		if _, hasES := m["eventSource"]; hasES {
			if _, hasEN := m["eventName"]; hasEN {
				if _, hasUI := m["userIdentity"]; hasUI {
					return Result{Kind: "report", ParserID: "cloudtrail-json", Format: "cloudtrail-json", Reason: "CloudTrail eventSource + eventName + userIdentity"}
				}
			}
		}
		// Kubernetes audit.k8s.io JSONL
		if _, hasAID := m["auditID"]; hasAID {
			if _, hasVerb := m["verb"]; hasVerb {
				if _, hasObj := m["objectRef"]; hasObj {
					return Result{Kind: "report", ParserID: "k8s-audit-jsonl", Format: "k8s-audit-jsonl", Reason: "K8s auditID + verb + objectRef"}
				}
				if av, _ := m["apiVersion"].(string); strings.Contains(strings.ToLower(av), "audit.k8s.io") {
					return Result{Kind: "report", ParserID: "k8s-audit-jsonl", Format: "k8s-audit-jsonl", Reason: "K8s auditID + verb + apiVersion"}
				}
			}
		}
		// Velociraptor artifact/hunt JSONL
		if hasAnyKey(m, "_Source", "Artifact") && hasAnyKey(m, "Fqdn", "ClientId", "Hostname", "ComputerName") {
			return Result{Kind: "report", ParserID: "velociraptor-jsonl", Format: "velociraptor-jsonl", Reason: "Velociraptor _Source/Artifact + host key"}
		}
		if t, _ := m["type"].(string); t == "fact" || t == "node" || t == "edge" {
			if _, ok := m["source_path"]; ok {
				return Result{Kind: "report", ParserID: "casegraph-jsonl", Format: "casegraph-jsonl", Reason: "casegraph custom JSONL"}
			}
		}
		if checked >= 8 {
			break
		}
	}
	return Result{}
}

func sniffYARA(raw []byte) bool {
	lines := bytes.Split(raw, []byte("\n"))
	sawHeader := false
	for i, bl := range lines {
		if i > 20 {
			break
		}
		line := strings.TrimSpace(string(bl))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "0x") && strings.Contains(line, ":$") {
			if sawHeader {
				return true
			}
		}
		if strings.Contains(line, " [") && strings.Contains(line, `="`) && strings.Contains(line, "] ") {
			sawHeader = true
		}
	}
	return false
}

func sniffTSharkTSV(raw []byte) bool {
	lines := bytes.Split(raw, []byte("\n"))
	for _, bl := range lines {
		line := strings.TrimRight(string(bl), "\r")
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) >= 7 {
			// Must begin with numeric frame number and decimal epoch timestamp.
			if isAllDigits(cols[0]) && strings.Contains(cols[1], ".") && isFloatPrefix(cols[1]) {
				return true
			}
		}
		return false
	}
	return false
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isFloatPrefix(s string) bool {
	dots := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			dots++
			if dots > 1 {
				return false
			}
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) >= 3 && dots == 1
}
