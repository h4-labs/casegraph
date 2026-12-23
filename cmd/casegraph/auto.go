package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/h4-labs/casegraph/internal/adapters"
	"github.com/h4-labs/casegraph/internal/chains"
	"github.com/h4-labs/casegraph/internal/export"
	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/sniff"
	"github.com/h4-labs/casegraph/internal/store"
	"github.com/h4-labs/casegraph/playbooks"
	"gopkg.in/yaml.v3"
)

type playbookSpec struct {
	ID          string   `yaml:"id" json:"id"`
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Skills      []string `yaml:"skills" json:"skills"`
	Parsers     []string `yaml:"parsers" json:"parsers"`
}

func loadPlaybooks() ([]playbookSpec, error) {
	entries, err := fs.ReadDir(playbooks.FS, ".")
	if err != nil {
		return nil, err
	}
	var out []playbookSpec
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		raw, err := fs.ReadFile(playbooks.FS, e.Name())
		if err != nil {
			return nil, err
		}
		var pb playbookSpec
		if err := yaml.Unmarshal(raw, &pb); err != nil {
			return nil, err
		}
		out = append(out, pb)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func cmdPlaybooks(args []string, stdout, stderr io.Writer) int {
	pbs, err := loadPlaybooks()
	if err != nil {
		fmt.Fprintf(stderr, "playbooks: %v\n", err)
		return 1
	}
	for _, pb := range pbs {
		fmt.Fprintf(stdout, "%-20s %s\n  skills : %s\n  parsers: %s\n",
			pb.ID, pb.Description, strings.Join(pb.Skills, ", "), strings.Join(pb.Parsers, ", "))
	}
	return 0
}

func cmdSniff(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: casegraph sniff <file-or-dir>")
		return 2
	}
	target := args[0]
	files := discoverCandidateFiles(target, 5000)
	if len(files) == 0 {
		fmt.Fprintln(stdout, "No readable files found.")
		return 0
	}
	for _, fp := range files {
		head, err := readHead(fp, 65536)
		if err != nil {
			continue
		}
		res := sniff.Detect(fp, head)
		if res.Kind == "unknown" {
			continue
		}
		fmt.Fprintf(stdout, "[%-8s] %-18s %-18s %s (%s)\n", res.Kind, firstNonEmptyStr(res.ParserID, res.Format), res.Format, fp, res.Reason)
	}
	return 0
}

func cmdChains(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chains", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "chains: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "chains: %v\n", err)
		return 1
	}
	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "chains: %v\n", err)
		return 1
	}
	rep := chains.Analyze(snap)
	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}
	printChainsSummary(stdout, rep)
	return 0
}

// cmdAuto is the zero-config one-command workbench entry point:
// sniff reports by content -> import all -> run matching installed CLIs -> correlate ->
// collapse into attack chains & choke points -> emit all interop exports in one shot.
func cmdAuto(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auto", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out-dir", "casegraph-out", "Output directory for case.db and all reports")
	dbPath := fs.String("db", "", "Optional explicit SQLite DB path (defaults to <out-dir>/case.db)")
	caseName := fs.String("name", "", "Optional case name (defaults to target basename)")
	playbookID := fs.String("playbook", "", "Optional playbook filter (supply-chain-ci, ai-agent-audit, dfir-host-net, electron-hardening)")
	runTools := fs.Bool("run-tools", true, "Execute matching installed CLI tools automatically")
	skillsDir := fs.String("skills-dir", "", "Optional directory of additional YAML skills")
	corrDir := fs.String("correlations-dir", "", "Optional directory of additional YAML correlation rules")
	failOn := fs.String("fail-on-chain", "", "Exit 1 if any correlated chain meets/exceeds CRITICAL, HIGH, MEDIUM, or LOW")
	if err := fs.Parse(reorderAutoArgs(args)); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: casegraph auto [flags] <target-dir-or-file>")
		return 2
	}
	target, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "auto: %v\n", err)
		return 1
	}
	if _, err := os.Stat(target); err != nil {
		fmt.Fprintf(stderr, "auto: target %s: %v\n", target, err)
		return 1
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		fmt.Fprintf(stderr, "auto: mkdir %s: %v\n", *outDir, err)
		return 1
	}
	if *dbPath == "" {
		*dbPath = filepath.Join(*outDir, "case.db")
	}
	if *caseName == "" {
		*caseName = filepath.Base(target)
	}

	var allowSkills, allowParsers map[string]bool
	if *playbookID != "" {
		pbs, err := loadPlaybooks()
		if err != nil {
			fmt.Fprintf(stderr, "auto: load playbooks: %v\n", err)
			return 1
		}
		var found *playbookSpec
		for i := range pbs {
			if pbs[i].ID == *playbookID {
				found = &pbs[i]
				break
			}
		}
		if found == nil {
			fmt.Fprintf(stderr, "auto: unknown playbook %q\n", *playbookID)
			return 2
		}
		allowSkills = map[string]bool{}
		for _, s := range found.Skills {
			allowSkills[s] = true
		}
		allowParsers = map[string]bool{}
		for _, p := range found.Parsers {
			allowParsers[p] = true
		}
		fmt.Fprintf(stdout, "Playbook: %s (%s)\n", found.ID, found.Name)
	}

	// Fresh DB ensures schema upgrades and reproducible output inside out-dir.
	_ = os.Remove(*dbPath)
	_ = os.Remove(*dbPath + "-wal")
	_ = os.Remove(*dbPath + "-shm")

	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "auto: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.CreateOrGetCase(ctx, *caseName, target, "auto")
	if err != nil {
		fmt.Fprintf(stderr, "auto: %v\n", err)
		return 1
	}
	if err := st.SeedDefaultHypotheses(ctx, c.ID); err != nil {
		fmt.Fprintf(stderr, "auto: %v\n", err)
		return 1
	}

	// 1. Always establish SHA-256 inventory baseline first.
	known := map[string]string{}
	if delta, msha, berr := adapters.RunBuiltinInventory(target, nil); berr == nil {
		if rid, rerr := st.RecordSkillRun(ctx, store.SkillRun{
			CaseID: c.ID, SkillID: "builtin-inventory", SkillVersion: version,
			BinaryPath: "builtin", TargetPath: target, Status: "FINDINGS", StdoutSHA256: msha,
		}); rerr == nil {
			_, _, _, _ = st.ApplyDelta(ctx, c.ID, rid, delta)
			for _, ef := range delta.EvidenceFiles {
				known[ef.Path] = ef.SHA256
			}
			fmt.Fprintf(stdout, "[INVENTORY  ] files=%d\n", len(delta.EvidenceFiles))
		}
	}

	// 2. Content-sniff every file and auto-import recognized tool reports.
	importedParsers := map[string]bool{}
	files := discoverCandidateFiles(target, 5000)
	for _, fp := range files {
		if strings.HasPrefix(filepath.Clean(fp), filepath.Clean(*outDir)) {
			continue
		}
		head, herr := readHead(fp, 65536)
		if herr != nil {
			continue
		}
		res := sniff.Detect(fp, head)
		if res.Kind != "report" || !skill.KnownParsers[res.ParserID] {
			continue
		}
		if allowParsers != nil && !allowParsers[res.ParserID] {
			continue
		}
		raw, rerr := os.ReadFile(fp)
		if rerr != nil {
			continue
		}
		fsha, _ := store.HashFileSHA256(fp)
		delta, perr := adapters.Parse(res.ParserID, raw, adapters.ParseContext{
			TargetPath: fp, OutputSHA256: fsha, KnownHashes: known,
		})
		if perr != nil {
			continue
		}
		status := "OK"
		if len(delta.Facts) > 0 {
			status = "FINDINGS"
		}
		rid, rerr := st.RecordSkillRun(ctx, store.SkillRun{
			CaseID: c.ID, SkillID: res.ParserID, BinaryPath: "auto-sniff",
			TargetPath: fp, Status: status, StdoutSHA256: fsha,
			Args: []string{"auto-import", res.Format, fp},
		})
		if rerr != nil {
			continue
		}
		n, e, f, aerr := st.ApplyDelta(ctx, c.ID, rid, delta)
		if aerr != nil {
			fmt.Fprintf(stdout, "[ERROR      ] sniff:%-16s %s: %v\n", res.ParserID, filepath.Base(fp), aerr)
			continue
		}
		importedParsers[res.ParserID] = true
		fmt.Fprintf(stdout, "[AUTO-IMPORT] %-16s (%s) nodes=%d edges=%d facts=%d\n", res.ParserID, filepath.Base(fp), n, e, f)
	}

	// 3. Optionally execute matching installed CLI collectors not already imported.
	if *runTools {
		specs, serr := loadSpecs(*skillsDir)
		if serr == nil {
			for _, sp := range specs {
				if sp.Builtin {
					continue
				}
				if allowSkills != nil && !allowSkills[sp.ID] {
					continue
				}
				if importedParsers[sp.Parser] {
					continue
				}
				if sp.ResolveBinary() == "" {
					continue
				}
				runTargets, skip := pickSkillTargets(sp, target, st, ctx, c.ID)
				if skip != "" {
					continue
				}
				for _, rt := range runTargets {
					runSp := sp
					if runSp.ID == "hayabusa" {
						if rdir := strings.TrimSpace(os.Getenv("HAYABUSA_RULES_DIR")); rdir != "" {
							runSp.Args = append(append([]string{}, sp.Args...), "-r", rdir)
							cdir := filepath.Join(rdir, "config")
							if _, e := os.Stat(cdir); e != nil {
								cdir = filepath.Join(filepath.Dir(rdir), "config")
							}
							if _, e := os.Stat(cdir); e == nil {
								runSp.Args = append(runSp.Args, "-c", cdir)
							}
						} else {
							continue
						}
					}
					res := skill.Run(ctx, runSp, rt, *outDir)
					if res.Status != "OK" {
						continue
					}
					delta, perr := adapters.Parse(runSp.Parser, res.Output, adapters.ParseContext{
						TargetPath: rt, OutputSHA256: res.StdoutSHA256, KnownHashes: known,
					})
					if perr != nil {
						continue
					}
					status := "OK"
					if len(delta.Facts) > 0 {
						status = "FINDINGS"
					}
					rid, rerr := st.RecordSkillRun(ctx, store.SkillRun{
						CaseID: c.ID, SkillID: runSp.ID, SkillVersion: runSp.Version,
						BinaryPath: res.BinaryPath, BinarySHA256: res.BinarySHA256, Args: res.Args,
						TargetPath: rt, Status: status, ExitCode: res.ExitCode,
						StdoutSHA256: res.StdoutSHA256, StderrSHA256: res.StderrSHA256,
						StartedAt: res.StartedAt, FinishedAt: res.FinishedAt,
					})
					if rerr != nil {
						continue
					}
					n, e, f, _ := st.ApplyDelta(ctx, c.ID, rid, delta)
					fmt.Fprintf(stdout, "[AUTO-RUN   ] %-16s nodes=%d edges=%d facts=%d\n", runSp.ID, n, e, f)
				}
			}
		}
	}

	// 4. Correlate & collapse into attack chains + choke points.
	if err := runCorrelationPass(ctx, st, c.ID, *corrDir, stdout); err != nil {
		fmt.Fprintf(stderr, "auto: correlate: %v\n", err)
		return 1
	}

	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "auto: snapshot: %v\n", err)
		return 1
	}
	rep := chains.Analyze(snap)

	// 5. Write full interop export bundle into out-dir.
	writeExport := func(name string, data []byte, werr error) {
		if werr != nil {
			fmt.Fprintf(stderr, "auto: export %s: %v\n", name, werr)
			return
		}
		_ = os.WriteFile(filepath.Join(*outDir, name), data, 0o600)
	}
	b, e := export.ToHTML(snap, version)
	writeExport("report.html", b, e)
	b, e = export.ToBloodHoundOpenGraph(snap)
	writeExport("bloodhound-opengraph.json", b, e)
	b, e = export.ToATTACKNavigatorLayer(snap)
	writeExport("attack-navigator.json", b, e)
	b, e = export.ToSTIXBundle(snap, version)
	writeExport("case.stix.json", b, e)
	b, e = export.ToOCSFJSONL(snap, version)
	writeExport("case.ocsf.jsonl", b, e)
	b, e = export.ToSARIF(snap, version)
	writeExport("case.sarif.json", b, e)
	writeExport("case.dot", []byte(export.ToDOT(snap)), nil)
	writeExport("casegraph-report.md", []byte(export.ToMarkdown(snap)), nil)

	sumDoc := map[string]any{
		"version": version,
		"summary": snap.Summary,
		"chains":  rep,
	}
	sumBytes, sumErr := json.MarshalIndent(sumDoc, "", "  ")
	writeExport("summary.json", sumBytes, sumErr)

	fmt.Fprintln(stdout, "")
	printChainsSummary(stdout, rep)
	fmt.Fprintf(stdout, "\nBundle written to %s (report.html, bloodhound-opengraph.json, attack-navigator.json, case.stix.json, case.ocsf.jsonl, case.sarif.json, case.dot, casegraph-report.md, summary.json, case.db)\n", *outDir)

	if *failOn != "" {
		thresh := sevThresholdRank(*failOn)
		if thresh > 0 {
			for _, ch := range rep.Chains {
				if ch.Correlated && sevThresholdRank(ch.Severity) >= thresh {
					fmt.Fprintf(stderr, "GATE FAILED: correlated chain %s has severity %s (>= %s)\n", ch.ID, ch.Severity, strings.ToUpper(*failOn))
					return 1
				}
			}
		}
	}
	return 0
}

func printChainsSummary(w io.Writer, rep chains.Report) {
	fmt.Fprintf(w, "VERDICT: %d raw fact(s) -> %d attack chain(s) (%d%% collapsed | %d correlated | max=%s)\n",
		rep.RawFactCount, rep.ChainCount, rep.CompressionPercent, rep.CorrelatedChains, rep.MaxChainSeverity)
	for _, ch := range rep.Chains {
		tag := "single"
		if ch.Correlated {
			tag = "CORR"
		}
		fmt.Fprintf(w, "  %-8s [%-8s] [%-6s] score=%-3d %s\n", ch.ID, ch.Severity, tag, ch.Score, ch.Title)
		if len(ch.PathSteps) > 0 {
			fmt.Fprintf(w, "           path: %s\n", strings.Join(ch.PathSteps, " -> "))
		}
	}
	if len(rep.ChokePoints) > 0 {
		fmt.Fprintln(w, "\nTop Choke-Point Remediations:")
		for i, cp := range rep.ChokePoints {
			if i >= 5 {
				break
			}
			fmt.Fprintf(w, "  #%d %-26s (%s) disconnects %d/%d high-crit facts across [%s] -> %s\n",
				i+1, cp.Label, cp.Kind, cp.Disconnected, cp.FactCount, strings.Join(cp.Collectors, ","), cp.Action)
		}
	}
}

func sevThresholdRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func discoverCandidateFiles(root string, maxFiles int) []string {
	fi, err := os.Stat(root)
	if err != nil {
		return nil
	}
	if !fi.IsDir() {
		return []string{root}
	}
	var out []string
	skipDirs := map[string]bool{".git": true, "node_modules": true, "__pycache__": true, ".venv": true, "venv": true}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() == 0 || info.Size() > 64*1024*1024 {
			return nil
		}
		out = append(out, p)
		if len(out) >= maxFiles {
			return filepath.SkipAll
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func readHead(path string, maxBytes int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, maxBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return buf[:n], nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// reorderAutoArgs moves flags ahead of positional arguments so both
// "casegraph auto ./dir --out-dir out" and "casegraph auto --out-dir out ./dir" work.
func reorderAutoArgs(args []string) []string {
	var flags, pos []string
	valueFlags := map[string]bool{
		"--out-dir": true, "-out-dir": true,
		"--db": true, "-db": true,
		"--name": true, "-name": true,
		"--playbook": true, "-playbook": true,
		"--skills-dir": true, "-skills-dir": true,
		"--correlations-dir": true, "-correlations-dir": true,
		"--fail-on-chain": true, "-fail-on-chain": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if valueFlags[a] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
