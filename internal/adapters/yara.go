package adapters

import (
	"bufio"
	"bytes"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

var (
	reYaraHeader = regexp.MustCompile(`^([A-Za-z0-9_]+)(?:\s+\[([^\]]*)\])?\s+(.+)$`)
	reYaraOffset = regexp.MustCompile(`^(0x[0-9a-fA-F]+):(\$[A-Za-z0-9_]+):`)
	reYaraMeta   = regexp.MustCompile(`([A-Za-z0-9_]+)\s*=\s*"([^"]*)"`)
)

// ParseYARA parses "yara -r -m -s" text output.
// Raw matched byte strings after the offset/identifier are intentionally discarded
// so YARA hits on credential patterns never persist secret literals in SQLite.
func ParseYARA(raw []byte, pc ParseContext) (store.GraphDelta, error) {
	var delta store.GraphDelta
	if len(bytes.TrimSpace(raw)) == 0 {
		return delta, nil
	}

	type pending struct {
		rule    string
		meta    map[string]string
		file    string
		offsets []string
	}
	var hits []pending
	var cur *pending

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if om := reYaraOffset.FindStringSubmatch(line); om != nil && cur != nil {
			if len(cur.offsets) < 12 {
				cur.offsets = append(cur.offsets, om[1]+":"+om[2])
			}
			continue
		}
		if hm := reYaraHeader.FindStringSubmatch(line); hm != nil {
			if cur != nil {
				hits = append(hits, *cur)
			}
			meta := map[string]string{}
			if hm[2] != "" {
				for _, mm := range reYaraMeta.FindAllStringSubmatch(hm[2], -1) {
					meta[strings.ToLower(mm[1])] = mm[2]
				}
			}
			cur = &pending{rule: hm[1], meta: meta, file: strings.TrimSpace(hm[3])}
		}
	}
	if cur != nil {
		hits = append(hits, *cur)
	}

	for _, h := range hits {
		src := resolveSourcePath(h.file, pc)
		sha := pc.resolveEvidenceHash(h.file, raw)
		sev := firstNonEmpty(h.meta["severity"], "MEDIUM")
		desc := firstNonEmpty(h.meta["description"], "YARA rule match "+h.rule)
		anchor := "yara:" + h.rule
		if len(h.offsets) > 0 {
			anchor = "offset:" + h.offsets[0] + ":rule:" + h.rule
		}
		detail := desc
		if len(h.offsets) > 0 {
			detail += " | matched offsets: " + strings.Join(h.offsets, ", ")
		}
		delta.Nodes = append(delta.Nodes, store.Node{Kind: "file", Key: src, Label: filepath.Base(src)})
		links := []store.NodeRef{{Kind: "file", Key: src, Role: "matched_file"}}
		if _, known := pc.KnownHashes[src]; known && redact.IsHexSHA256(sha) {
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "hash", Key: sha, Label: sha[:12]})
			delta.Edges = append(delta.Edges, store.EdgeInput{
				SrcKind: "file", SrcKey: src, Rel: "has_sha256", DstKind: "hash", DstKey: sha, EvidenceRef: anchor,
			})
			links = append(links, store.NodeRef{Kind: "hash", Key: sha, Role: "sha256"})
		}
		delta.Facts = append(delta.Facts, store.FactInput{
			HypothesisID:   pc.HypothesisID,
			RuleID:         "YARA-" + strings.ToUpper(h.rule),
			Severity:       sev,
			Title:          redact.ScrubText(h.rule + ": " + desc),
			Detail:         redact.ScrubText(detail),
			SourcePath:     src,
			EvidenceSHA256: sha,
			AnchorRef:      anchor,
			Links:          links,
		})
	}
	return delta, sc.Err()
}
