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
	case "agentir-case":
		return ParseAgentIRCase(raw, pc)
	case "asar-census":
		return ParseAsarCensus(raw, pc)
	case "bundletrace-json":
		return ParseBundletraceJSON(raw, pc)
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
	case "grype-json":
		return ParseGrypeJSON(raw, pc)
	case "cyclonedx-json":
		return ParseCycloneDXJSON(raw, pc)
	case "spdx-json":
		return ParseSPDXJSON(raw, pc)
	case "cloudtrail-json":
		return ParseCloudTrailJSON(raw, pc)
	case "k8s-audit-jsonl":
		return ParseK8sAuditJSONL(raw, pc)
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
	if cand, ok := safeLocalEvidencePath(path, pc.TargetPath); ok {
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

// safeLocalEvidencePath permits hashing a path reported inside untrusted tool output
// only when it resolves to a regular file equal to or strictly within targetPath
// without traversing outside targetPath or following symlinks/devices.
func safeLocalEvidencePath(rawPath, targetPath string) (string, bool) {
	if strings.TrimSpace(rawPath) == "" || strings.TrimSpace(targetPath) == "" {
		return "", false
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", false
	}
	tInfo, err := os.Stat(absTarget)
	if err != nil {
		return "", false
	}
	cand := rawPath
	if !filepath.IsAbs(cand) && tInfo.IsDir() {
		cand = filepath.Join(absTarget, rawPath)
	}
	absCand, err := filepath.Abs(cand)
	if err != nil {
		return "", false
	}
	cInfo, err := os.Lstat(absCand)
	if err != nil || !cInfo.Mode().IsRegular() {
		return "", false
	}
	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return "", false
	}
	realCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", false
	}
	if !tInfo.IsDir() {
		return realCand, strings.EqualFold(filepath.Clean(realCand), filepath.Clean(realTarget))
	}
	rel, err := filepath.Rel(realTarget, realCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return realCand, true
}

func resolveSourcePath(rawPath string, pc ParseContext) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		p = pc.TargetPath
	}
	return redact.CleanTargetPath(p)
}
