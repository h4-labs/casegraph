package adapters

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/store"
)

const (
	MaxInventoryFiles    = 5000
	MaxInventoryHashSize = 256 << 20 // 256 MiB cap per file
)

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
}

// RunBuiltinInventory walks targetPath offline without executing anything,
// recording SHA-256 digests, magic file types, and baseline Entity Graph nodes.
func RunBuiltinInventory(targetPath string, hypID *int64) (store.GraphDelta, string, error) {
	var delta store.GraphDelta
	root, err := filepath.Abs(targetPath)
	if err != nil {
		return delta, "", err
	}
	info, err := os.Stat(root)
	if err != nil {
		return delta, "", err
	}

	var count int
	manifestHasher := sha256.New()

	visit := func(path string, fi os.FileInfo) error {
		if count >= MaxInventoryFiles {
			return fs.SkipAll
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil
		}
		if fi.Size() > MaxInventoryHashSize {
			return nil
		}
		head, digest, herr := inspectFile(path)
		if herr != nil {
			return nil
		}
		count++
		clean := redact.CleanTargetPath(path)
		kind := classifyFile(clean, head)

		fmt.Fprintf(manifestHasher, "%s\t%s\t%d\n", digest, kind, fi.Size())
		delta.EvidenceFiles = append(delta.EvidenceFiles, store.EvidenceFile{
			Path:      clean,
			SHA256:    digest,
			SizeBytes: fi.Size(),
			FileKind:  kind,
		})
		delta.Nodes = append(delta.Nodes,
			store.Node{
				Kind:  "file",
				Key:   clean,
				Label: filepath.Base(clean),
				Meta:  map[string]any{"kind": kind, "size_bytes": fi.Size(), "sha256": digest},
			},
			store.Node{
				Kind:  "hash",
				Key:   digest,
				Label: "sha256:" + digest[:16],
				Meta:  map[string]any{"algorithm": "sha256"},
			},
		)
		delta.Edges = append(delta.Edges, store.EdgeInput{
			SrcKind:     "file",
			SrcKey:      clean,
			Rel:         "has_sha256",
			DstKind:     "hash",
			DstKey:      digest,
			EvidenceRef: "sha256:" + digest[:16],
		})

		switch kind {
		case "github_workflow":
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "workflow", Key: clean, Label: filepath.Base(clean)})
			delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "file", SrcKey: clean, Rel: "defines_workflow", DstKind: "workflow", DstKey: clean, EvidenceRef: "path"})
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID: hypID, RuleID: "INV-WORKFLOW", Severity: "INFO",
				Title: "GitHub Actions workflow detected", Detail: clean,
				SourcePath: clean, EvidenceSHA256: digest, AnchorRef: "file:header",
				Links: []store.NodeRef{{Kind: "file", Key: clean, Role: "source"}, {Kind: "workflow", Key: clean, Role: "observable"}},
			})
		case "electron_asar":
			delta.Nodes = append(delta.Nodes, store.Node{Kind: "electron_app", Key: filepath.ToSlash(filepath.Dir(clean)), Label: filepath.Base(filepath.Dir(clean))})
			delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "file", SrcKey: clean, Rel: "packages_app", DstKind: "electron_app", DstKey: filepath.ToSlash(filepath.Dir(clean)), EvidenceRef: "asar-header"})
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID: hypID, RuleID: "INV-ASAR", Severity: "INFO",
				Title: "Electron ASAR archive detected", Detail: clean,
				SourcePath: clean, EvidenceSHA256: digest, AnchorRef: "magic:asar-pickle",
				Links: []store.NodeRef{{Kind: "file", Key: clean, Role: "source"}},
			})
		case "agent_store", "sqlite_db", "sqlite_wal":
			if kind == "agent_store" || strings.Contains(strings.ToLower(clean), ".claude") || strings.Contains(strings.ToLower(clean), ".cursor") || strings.Contains(strings.ToLower(clean), "opencode") {
				delta.Nodes = append(delta.Nodes, store.Node{Kind: "agent_session", Key: clean, Label: filepath.Base(clean), Meta: map[string]any{"kind": kind}})
				delta.Edges = append(delta.Edges, store.EdgeInput{SrcKind: "file", SrcKey: clean, Rel: "backs_session", DstKind: "agent_session", DstKey: clean, EvidenceRef: "magic:" + kind})
			}
		case "evtx", "pcap":
			delta.Facts = append(delta.Facts, store.FactInput{
				HypothesisID: hypID, RuleID: "INV-" + strings.ToUpper(kind), Severity: "INFO",
				Title: "Forensic " + strings.ToUpper(kind) + " artifact detected", Detail: clean,
				SourcePath: clean, EvidenceSHA256: digest, AnchorRef: "magic:" + kind,
				Links: []store.NodeRef{{Kind: "file", Key: clean, Role: "source"}},
			})
		}
		return nil
	}

	if !info.IsDir() {
		if err := visit(root, info); err != nil {
			return delta, "", err
		}
	} else {
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			fi, ferr := d.Info()
			if ferr != nil {
				return nil
			}
			return visit(p, fi)
		})
		if err != nil && err != fs.SkipAll {
			return delta, "", err
		}
	}

	return delta, hex.EncodeToString(manifestHasher.Sum(nil)), nil
}

func inspectFile(path string) (head []byte, shaHex string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	buf := make([]byte, 32)
	n, _ := io.ReadFull(f, buf)
	head = buf[:n]

	h := sha256.New()
	if n > 0 {
		h.Write(head)
	}
	if _, err := io.Copy(h, f); err != nil {
		return nil, "", err
	}
	return head, hex.EncodeToString(h.Sum(nil)), nil
}

func classifyFile(cleanPath string, head []byte) string {
	lower := strings.ToLower(cleanPath)
	switch {
	case bytes.HasPrefix(head, []byte("SQLite format 3\x00")):
		return "sqlite_db"
	case bytes.HasPrefix(head, []byte{0x37, 0x7f, 0x06, 0x82}) || bytes.HasPrefix(head, []byte{0x37, 0x7f, 0x06, 0x83}):
		return "sqlite_wal"
	case bytes.HasPrefix(head, []byte("ElfFile\x00")):
		return "evtx"
	case bytes.HasPrefix(head, []byte{0xd4, 0xc3, 0xb2, 0xa1}) ||
		bytes.HasPrefix(head, []byte{0xa1, 0xb2, 0xc3, 0xd4}) ||
		bytes.HasPrefix(head, []byte{0x0a, 0x0d, 0x0d, 0x0a}):
		return "pcap"
	case bytes.HasPrefix(head, []byte("\x7fELF")):
		return "elf"
	case bytes.HasPrefix(head, []byte("MZ")):
		return "pe"
	case bytes.HasPrefix(head, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
		bytes.HasPrefix(head, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.HasPrefix(head, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "macho"
	}
	if (strings.HasPrefix(lower, ".github/workflows/") || strings.Contains(lower, "/.github/workflows/")) && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
		return "github_workflow"
	}
	if strings.HasSuffix(lower, ".asar") {
		return "electron_asar"
	}
	if strings.HasPrefix(lower, ".claude/") || strings.Contains(lower, "/.claude/") ||
		strings.HasPrefix(lower, ".cursor/") || strings.Contains(lower, "/.cursor/") ||
		strings.HasSuffix(lower, "settings.local.json") {
		return "agent_store"
	}
	if strings.HasSuffix(lower, ".evtx") {
		return "evtx"
	}
	if strings.HasSuffix(lower, ".pcap") || strings.HasSuffix(lower, ".pcapng") {
		return "pcap"
	}
	if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".env") {
		return "text_config"
	}
	return "file"
}
