package adapters

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

// ParseContext supplies file-hash lookup and provenance fallback digests to parsers.
type ParseContext struct {
	TargetPath   string
	OutputSHA256 string
	HypothesisID *int64
	KnownHashes  map[string]string
}

// Parse dispatches raw tool output into a deterministic normalized GraphDelta.
func Parse(parserID string, raw []byte, pc ParseContext) (store.GraphDelta, error) {
	switch parserID {
	case "agentir-leakcheck":
		return ParseAgentIRLeakcheck(raw, pc)
	case "asar-census":
		return ParseAsarCensus(raw, pc)
	case "secretscan":
		return ParseSecretScan(raw, pc)
	case "zizmor":
		return ParseZizmor(raw, pc)
	case "hayabusa":
		return ParseHayabusa(raw, pc)
	case "tshark-tsv":
		return ParseTSharkTSV(raw, pc)
	case "mcp-diff":
		return ParseMCPDiff(raw, pc)
	case "yara":
		return ParseYARA(raw, pc)
	case "ocsf-jsonl":
		return ParseOCSFJSONL(raw, pc)
	case "sarif":
		return ParseSARIF(raw, pc)
	case "suricata-eve":
		return ParseSuricataEVE(raw, pc)
	case "zeek-jsonl":
		return ParseZeekJSONL(raw, pc)
	case "trivy-json":
		return ParseTrivyJSON(raw, pc)
	case "cyclonedx-json":
		return ParseCycloneDXJSON(raw, pc)
	case "cloudtrail-json":
		return ParseCloudTrailJSON(raw, pc)
	case "nuclei-jsonl":
		return ParseNucleiJSONL(raw, pc)
	case "osv-json":
		return ParseOSVJSON(raw, pc)
	case "velociraptor-jsonl":
		return ParseVelociraptorJSONL(raw, pc)
	case "casegraph-jsonl":
		return ParseGenericJSONL(raw, pc)
	default:
		return store.GraphDelta{}, fmt.Errorf("unknown parser %q", parserID)
	}
}

func (pc ParseContext) resolveEvidenceHash(path string, rawOutput []byte) string {
	clean := redact.CleanTargetPath(path)
	if h, ok := pc.KnownHashes[clean]; ok && redact.IsHexSHA256(h) {
		return h
	}
	if path != "" {
		cand := path
		if !filepath.IsAbs(cand) && pc.TargetPath != "" {
			if fi, err := os.Stat(pc.TargetPath); err == nil && fi.IsDir() {
				cand = filepath.Join(pc.TargetPath, path)
			}
		}
		if h, err := store.HashFileSHA256(cand); err == nil {
			if pc.KnownHashes != nil {
				pc.KnownHashes[clean] = h
			}
			return h
		}
	}
	if redact.IsHexSHA256(pc.OutputSHA256) {
		return pc.OutputSHA256
	}
	sum := sha256.Sum256(rawOutput)
	return hex.EncodeToString(sum[:])
}

func resolveSourcePath(rawPath string, pc ParseContext) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		p = pc.TargetPath
	}
	return redact.CleanTargetPath(p)
}
