package skill

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Spec defines an open, declarative collector adapter in YAML.
// Skills invoke existing CLI binaries via explicit argv arrays (never a shell)
// and feed stdout/output JSON into a registered deterministic parser.
type Spec struct {
	ID             string   `yaml:"id" json:"id"`
	Name           string   `yaml:"name" json:"name"`
	Version        string   `yaml:"version" json:"version"`
	Description    string   `yaml:"description" json:"description"`
	Hypothesis     string   `yaml:"hypothesis,omitempty" json:"hypothesis,omitempty"`
	Category       string   `yaml:"category" json:"category"`
	Builtin        bool     `yaml:"builtin,omitempty" json:"builtin,omitempty"`
	Binaries       []string `yaml:"binaries,omitempty" json:"binaries,omitempty"`
	ExtraSearchDir []string `yaml:"extra_search_dirs,omitempty" json:"extra_search_dirs,omitempty"`
	Args           []string `yaml:"args,omitempty" json:"args,omitempty"`
	Parser         string   `yaml:"parser" json:"parser"`
	OutputMode     string   `yaml:"output_mode,omitempty" json:"output_mode,omitempty"` // stdout | file
	OutputFlag     string   `yaml:"output_flag,omitempty" json:"output_flag,omitempty"`
	OutputExt      string   `yaml:"output_ext,omitempty" json:"output_ext,omitempty"`
	OKExitCodes    []int    `yaml:"ok_exit_codes,omitempty" json:"ok_exit_codes,omitempty"`
	TimeoutSeconds int      `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	TargetTypes    []string `yaml:"target_types,omitempty" json:"target_types,omitempty"` // dir | file | pcap | evtx
	FileExts       []string `yaml:"file_exts,omitempty" json:"file_exts,omitempty"`
	InstallHint    string   `yaml:"install_hint,omitempty" json:"install_hint,omitempty"`
	OriginPath     string   `yaml:"-" json:"origin_path,omitempty"`
}

// KnownParsers lists built-in parser identifiers plus the open casegraph.v1 JSONL format.
var KnownParsers = map[string]bool{
	"builtin-inventory":  true,
	"agentir-leakcheck":  true,
	"agentir-case":       true,
	"asar-census":        true,
	"bundletrace-json":   true,
	"secretscan":         true,
	"zizmor":             true,
	"hayabusa":           true,
	"tshark-tsv":         true,
	"mcp-diff":           true,
	"yara":               true,
	"ocsf-jsonl":         true,
	"sarif":              true,
	"suricata-eve":       true,
	"zeek-jsonl":         true,
	"trivy-json":         true,
	"grype-json":         true,
	"cyclonedx-json":     true,
	"spdx-json":          true,
	"cloudtrail-json":    true,
	"k8s-audit-jsonl":    true,
	"nuclei-jsonl":       true,
	"osv-json":           true,
	"velociraptor-jsonl": true,
	"casegraph-jsonl":    true,
}

// ParseSpec parses and strictly validates a YAML skill specification.
func ParseSpec(data []byte, origin string) (Spec, error) {
	var sp Spec
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&sp); err != nil {
		return Spec{}, fmt.Errorf("parse %s: %w", origin, err)
	}
	sp.OriginPath = origin
	if err := sp.Validate(); err != nil {
		return Spec{}, fmt.Errorf("invalid skill %s: %w", origin, err)
	}
	return sp, nil
}

// Validate checks schema invariants and rejects unsafe shell/traversal patterns.
func (sp *Spec) Validate() error {
	sp.ID = strings.TrimSpace(sp.ID)
	if sp.ID == "" {
		return errors.New("id is required")
	}
	for _, r := range sp.ID {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return fmt.Errorf("id %q must use lowercase letters, digits, '-' or '_'", sp.ID)
		}
	}
	if strings.TrimSpace(sp.Name) == "" {
		return errors.New("name is required")
	}
	if !KnownParsers[sp.Parser] {
		return fmt.Errorf("unknown parser %q", sp.Parser)
	}
	if !sp.Builtin && len(sp.Binaries) == 0 {
		return errors.New("non-builtin skill requires at least one binary name")
	}
	for _, b := range sp.Binaries {
		if strings.ContainsAny(b, `/\`) || strings.Contains(b, "..") || strings.TrimSpace(b) == "" {
			return fmt.Errorf("binary %q must be a bare executable name (no path separators)", b)
		}
	}
	for _, a := range sp.Args {
		if strings.Contains(a, "\x00") {
			return errors.New("argument contains NUL byte")
		}
		if strings.Contains(a, "{{") && a != "{{target}}" && a != "{{tmp_out}}" && a != "{{case_dir}}" {
			return fmt.Errorf("unsupported placeholder in arg %q (allowed: {{target}}, {{tmp_out}}, {{case_dir}})", a)
		}
	}
	if sp.OutputMode == "" {
		sp.OutputMode = "stdout"
	}
	if sp.OutputMode != "stdout" && sp.OutputMode != "file" {
		return fmt.Errorf("output_mode must be stdout or file, got %q", sp.OutputMode)
	}
	if sp.OutputMode == "file" {
		hasTmp := false
		for _, a := range sp.Args {
			if strings.Contains(a, "{{tmp_out}}") {
				hasTmp = true
				break
			}
		}
		if !hasTmp {
			return errors.New("output_mode=file requires {{tmp_out}} in args")
		}
	}
	if sp.OutputExt != "" {
		if !strings.HasPrefix(sp.OutputExt, ".") || strings.ContainsAny(sp.OutputExt, `/\`+"\x00") || strings.Contains(sp.OutputExt, "..") {
			return fmt.Errorf("output_ext %q must be a simple dot-prefixed extension", sp.OutputExt)
		}
	}
	if sp.TimeoutSeconds == 0 {
		sp.TimeoutSeconds = 120
	}
	if sp.TimeoutSeconds < 1 || sp.TimeoutSeconds > 3600 {
		return fmt.Errorf("timeout_seconds must be 1..3600, got %d", sp.TimeoutSeconds)
	}
	if len(sp.OKExitCodes) == 0 {
		sp.OKExitCodes = []int{0}
	}
	return nil
}

// AllowsExit reports whether code is treated as a valid run exit status.
func (sp Spec) AllowsExit(code int) bool {
	for _, ok := range sp.OKExitCodes {
		if ok == code {
			return true
		}
	}
	return false
}

// ResolveBinary searches PATH and optional extra directories for the executable.
func (sp Spec) ResolveBinary() string {
	if sp.Builtin {
		return "builtin"
	}
	for _, name := range sp.Binaries {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
		if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
			if p, err := exec.LookPath(name + ".exe"); err == nil {
				return p
			}
		}
	}
	for _, dir := range sp.ExtraSearchDir {
		for _, name := range sp.Binaries {
			cand := filepath.Join(dir, name)
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				return cand
			}
		}
	}
	return ""
}

// LoadFromFS loads all *.yaml skill specs from an embedded or OS directory.
func LoadFromFS(fsys fs.FS, dir string) ([]Spec, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var specs []Spec
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		p := dir + "/" + e.Name()
		if dir == "." {
			p = e.Name()
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		sp, err := ParseSpec(data, p)
		if err != nil {
			return nil, err
		}
		specs = append(specs, sp)
	}
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].Builtin != specs[j].Builtin {
			return specs[i].Builtin
		}
		return specs[i].ID < specs[j].ID
	})
	return specs, nil
}

// LoadFromDir loads and validates all *.yaml skill specs from a filesystem directory,
// optionally overlaying user skills over embedded defaults.
func LoadWithOverlay(embedded embed.FS, embDir, overlayDir string) ([]Spec, error) {
	byID := map[string]Spec{}
	base, err := LoadFromFS(embedded, embDir)
	if err != nil {
		return nil, err
	}
	for _, sp := range base {
		byID[sp.ID] = sp
	}
	if overlayDir != "" {
		if fi, statErr := os.Stat(overlayDir); statErr == nil && fi.IsDir() {
			extra, err := LoadFromFS(os.DirFS(overlayDir), ".")
			if err != nil {
				return nil, err
			}
			for _, sp := range extra {
				byID[sp.ID] = sp
			}
		}
	}
	out := make([]Spec, 0, len(byID))
	for _, sp := range byID {
		out = append(out, sp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Builtin != out[j].Builtin {
			return out[i].Builtin
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}
