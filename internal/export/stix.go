package export

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// Fixed RFC 4122 namespace UUID derived for deterministic h4-labs casegraph STIX 2.1 IDs.
var stixNamespace = [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}

func stixID(objType, canonicalKey string) string {
	h := sha1.New()
	h.Write(stixNamespace[:])
	h.Write([]byte("casegraph:" + objType + ":" + canonicalKey))
	sum := h.Sum(nil)
	sum[6] = (sum[6] & 0x0f) | 0x50 // UUIDv5
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	hx := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s--%s-%s-%s-%s-%s", objType, hx[0:8], hx[8:12], hx[12:16], hx[16:20], hx[20:32])
}

// ToSTIXBundle exports the dual graph as a deterministic STIX 2.1 JSON bundle
// suitable for ingestion by MISP, OpenCTI, and compatible threat-intel platforms.
func ToSTIXBundle(snap store.Snapshot, version string) ([]byte, error) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	if snap.Summary.Case.UpdatedAt != "" {
		if t, err := time.Parse(time.RFC3339, snap.Summary.Case.UpdatedAt); err == nil {
			now = t.UTC().Format("2006-01-02T15:04:05.000Z")
		}
	}

	objects := make([]map[string]any, 0)
	seenID := map[string]bool{}
	addObj := func(obj map[string]any) string {
		id, _ := obj["id"].(string)
		if id == "" || seenID[id] {
			return id
		}
		seenID[id] = true
		objects = append(objects, obj)
		return id
	}

	identityID := stixID("identity", "h4-labs:casegraph")
	addObj(map[string]any{
		"type":           "identity",
		"spec_version":   "2.1",
		"id":             identityID,
		"created":        now,
		"modified":       now,
		"name":           "casegraph (" + version + ")",
		"identity_class": "system",
	})

	nodeIDToSTIX := map[int64]string{}
	reportRefs := []string{identityID}
	appendRef := func(id string) {
		if id != "" {
			reportRefs = append(reportRefs, id)
		}
	}

	for _, n := range snap.Nodes {
		var obj map[string]any
		switch n.Kind {
		case "ip":
			ip := net.ParseIP(strings.TrimSpace(n.Key))
			if ip == nil {
				continue
			}
			t := "ipv4-addr"
			if ip.To4() == nil {
				t = "ipv6-addr"
			}
			id := stixID(t, ip.String())
			obj = map[string]any{"type": t, "spec_version": "2.1", "id": id, "value": ip.String()}
		case "domain":
			id := stixID("domain-name", strings.ToLower(n.Key))
			obj = map[string]any{"type": "domain-name", "spec_version": "2.1", "id": id, "value": strings.ToLower(n.Key)}
		case "hash":
			h := strings.ToLower(n.Key)
			if len(h) != 64 || !isHex(h) {
				continue
			}
			id := stixID("file", "sha256:"+h)
			obj = map[string]any{"type": "file", "spec_version": "2.1", "id": id, "hashes": map[string]string{"SHA-256": h}}
		case "file":
			id := stixID("file", "path:"+n.Key)
			obj = map[string]any{"type": "file", "spec_version": "2.1", "id": id, "name": n.Label}
		case "process":
			id := stixID("process", n.Key)
			obj = map[string]any{"type": "process", "spec_version": "2.1", "id": id, "command_line": n.Key}
		case "user":
			id := stixID("user-account", n.Key)
			obj = map[string]any{"type": "user-account", "spec_version": "2.1", "id": id, "account_login": n.Key}
		case "package":
			id := stixID("software", n.Key)
			obj = map[string]any{"type": "software", "spec_version": "2.1", "id": id, "name": n.Label}
			if strings.HasPrefix(n.Key, "pkg:") {
				obj["x_casegraph_purl"] = n.Key
			}
		case "cve":
			id := stixID("vulnerability", strings.ToUpper(n.Key))
			obj = map[string]any{
				"type":         "vulnerability",
				"spec_version": "2.1",
				"id":           id,
				"created":      now,
				"modified":     now,
				"name":         strings.ToUpper(n.Key),
			}
		default:
			continue
		}
		sid := addObj(obj)
		nodeIDToSTIX[n.ID] = sid
		appendRef(sid)
	}

	// Emit typed relationships between mapped STIX objects.
	for _, ed := range snap.Edges {
		src, okS := nodeIDToSTIX[ed.SrcNodeID]
		dst, okD := nodeIDToSTIX[ed.DstNodeID]
		if !okS || !okD || src == dst {
			continue
		}
		relName := "related-to"
		// STIX 2.1 defines software -> vulnerability using related-to (not "has").
		rid := stixID("relationship", src+"|"+relName+"|"+dst+"|"+ed.Rel)
		if added := addObj(map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                rid,
			"created":           now,
			"modified":          now,
			"created_by_ref":    identityID,
			"relationship_type": relName,
			"description":       ed.Rel,
			"source_ref":        src,
			"target_ref":        dst,
		}); added != "" {
			appendRef(added)
		}
	}

	// Emit attack-pattern, indicator, and relationship links for non-INFO findings.
	for _, f := range snap.Facts {
		sev := strings.ToUpper(f.Severity)
		if sev == "INFO" {
			continue
		}
		created := now
		if ms := parseTimeMillis(f.ObservedAt); ms > 0 {
			created = time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
		}
		pattern := buildSTIXPattern(f, snap.Nodes, nodeIDToSTIX)
		if pattern == "" {
			if len(f.EvidenceSHA256) == 64 && isHex(strings.ToLower(f.EvidenceSHA256)) {
				pattern = fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", strings.ToLower(f.EvidenceSHA256))
			} else if strings.TrimSpace(f.SourcePath) != "" {
				safeSrc := redact.ScrubText(f.SourcePath)
				esc := strings.ReplaceAll(strings.ReplaceAll(safeSrc, `\`, `\\`), "'", "\\'")
				pattern = fmt.Sprintf("[file:name = '%s']", esc)
			} else {
				continue
			}
		}
		idKey := fmt.Sprintf("%s:%s:%s:%s", f.RuleID, f.SkillID, f.EvidenceSHA256, f.AnchorRef)
		if f.EvidenceSHA256 == "" && f.AnchorRef == "" {
			idKey = fmt.Sprintf("%s:%s:fact-%d:%s", f.RuleID, f.SkillID, f.ID, f.Title)
		}
		indID := stixID("indicator", idKey)
		indObj := map[string]any{
			"type":            "indicator",
			"spec_version":    "2.1",
			"id":              indID,
			"created":         created,
			"modified":        created,
			"created_by_ref":  identityID,
			"name":            f.RuleID + ": " + f.Title,
			"description":     fmt.Sprintf("%s (anchor=%s)", f.Detail, f.AnchorRef),
			"pattern":         pattern,
			"pattern_type":    "stix",
			"valid_from":      created,
			"indicator_types": []string{"malicious-activity"},
			"labels":          []string{strings.ToLower(sev), strings.ToLower(f.SkillID)},
		}
		addObj(indObj)
		appendRef(indID)

		for _, t := range attack.MapFact(f.RuleID, f.Title, f.Detail) {
			apID := stixID("attack-pattern", t.ID)
			addObj(map[string]any{
				"type":           "attack-pattern",
				"spec_version":   "2.1",
				"id":             apID,
				"created":        now,
				"modified":       now,
				"created_by_ref": identityID,
				"name":           t.ID + " " + t.Name,
				"external_references": []map[string]string{
					{"source_name": "mitre-attack", "external_id": t.ID},
				},
			})
			appendRef(apID)
			rid := stixID("relationship", indID+"|indicates|"+apID)
			addObj(map[string]any{
				"type":              "relationship",
				"spec_version":      "2.1",
				"id":                rid,
				"created":           created,
				"modified":          created,
				"created_by_ref":    identityID,
				"relationship_type": "indicates",
				"source_ref":        indID,
				"target_ref":        apID,
			})
			appendRef(rid)
		}

		for _, nid := range f.LinkedNodeIDs {
			targetSTIX, ok := nodeIDToSTIX[nid]
			if !ok {
				continue
			}
			rid := stixID("relationship", indID+"|related-to|"+targetSTIX)
			addObj(map[string]any{
				"type":              "relationship",
				"spec_version":      "2.1",
				"id":                rid,
				"created":           created,
				"modified":          created,
				"created_by_ref":    identityID,
				"relationship_type": "related-to",
				"source_ref":        indID,
				"target_ref":        targetSTIX,
			})
			appendRef(rid)
		}
	}

	// Deduplicate report object_refs preserving order.
	dedupRefs := make([]string, 0, len(reportRefs))
	seenRef := map[string]bool{}
	for _, r := range reportRefs {
		if seenID[r] && !seenRef[r] {
			seenRef[r] = true
			dedupRefs = append(dedupRefs, r)
		}
	}
	repID := stixID("report", snap.Summary.Case.Name+":"+snap.Summary.Case.TargetPath)
	addObj(map[string]any{
		"type":           "report",
		"spec_version":   "2.1",
		"id":             repID,
		"created":        now,
		"modified":       now,
		"created_by_ref": identityID,
		"name":           "casegraph report: " + snap.Summary.Case.Name,
		"published":      now,
		"report_types":   []string{"threat-report"},
		"object_refs":    dedupRefs,
	})

	bundle := map[string]any{
		"type":    "bundle",
		"id":      stixID("bundle", snap.Summary.Case.Name+":"+now),
		"objects": objects,
	}
	return json.MarshalIndent(bundle, "", "  ")
}

func buildSTIXPattern(f store.Fact, nodes []store.Node, mapped map[int64]string) string {
	nodeByID := map[int64]store.Node{}
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	for _, nid := range f.LinkedNodeIDs {
		n, ok := nodeByID[nid]
		if !ok || mapped[nid] == "" {
			continue
		}
		esc := strings.ReplaceAll(n.Key, `\`, `\\`)
		esc = strings.ReplaceAll(esc, "'", "\\'")
		switch n.Kind {
		case "hash":
			return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", strings.ToLower(esc))
		case "domain":
			return fmt.Sprintf("[domain-name:value = '%s']", strings.ToLower(esc))
		case "ip":
			if ip := net.ParseIP(strings.TrimSpace(n.Key)); ip != nil {
				if ip.To4() == nil {
					return fmt.Sprintf("[ipv6-addr:value = '%s']", ip.String())
				}
				return fmt.Sprintf("[ipv4-addr:value = '%s']", ip.String())
			}
			return fmt.Sprintf("[ipv4-addr:value = '%s']", esc)
		}
	}
	return ""
}
