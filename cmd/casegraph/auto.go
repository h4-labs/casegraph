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
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h4-labs/casegraph/correlations"
	"github.com/h4-labs/casegraph/internal/adapters"
	"github.com/h4-labs/casegraph/internal/archive"
	"github.com/h4-labs/casegraph/internal/chains"
	"github.com/h4-labs/casegraph/internal/correlate"
	"github.com/h4-labs/casegraph/internal/diff"
	"github.com/h4-labs/casegraph/internal/export"
	"github.com/h4-labs/casegraph/internal/policy"
	"github.com/h4-labs/casegraph/internal/redact"
	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/sniff"
	"github.com/h4-labs/casegraph/internal/store"
	"github.com/h4-labs/casegraph/internal/timeline"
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
		fmt.Fprintln(stderr, "usage: casegraph sniff <file-or-dir|->")
		return 2
	}
	if args[0] == "-" {
		head, err := io.ReadAll(io.LimitReader(os.Stdin, 65536))
		if err != nil {
			fmt.Fprintf(stderr, "sniff stdin: %v\n", err)
			return 1
		}
		res := sniff.Detect("stdin", head)
		fmt.Fprintf(stdout, "[%-8s] %-18s %-18s stdin (%s)\n", res.Kind, firstNonEmptyStr(res.ParserID, res.Format), res.Format, res.Reason)
		return 0
	}
	target := args[0]
	if archive.IsSupported(target) {
		tmp, err := os.MkdirTemp("", "casegraph-sniff-*")
		if err != nil {
			fmt.Fprintf(stderr, "sniff: %v\n", err)
			return 1
		}
		defer os.RemoveAll(tmp)
		if _, err := archive.ExtractSafe(target, tmp); err != nil {
			fmt.Fprintf(stderr, "sniff archive: %v\n", err)
			return 1
		}
		target = tmp
	}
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
	window := fs.Duration("window", chains.DefaultWindow, "Max gap between dated facts bridged via shared observables (0 disables)")
	allowGeneric := fs.Bool("allow-generic-bridges", false, "Allow generic OS binaries (powershell.exe, cmd.exe, notepad.exe, etc.) to bridge chains")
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
	rep := chains.AnalyzeWithOptions(snap, chains.Options{Window: *window, AllowGenericBridges: *allowGeneric})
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
// accepts directories, single files, .zip/.tar.gz triage archives, or stdin ("-");
// applies .casegraph.yml expiring suppressions; runs installed CLIs in parallel;
// supports stateful --baseline regression gating; exports 11 interoperable artifacts.
func cmdAuto(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auto", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out-dir", "casegraph-out", "Output directory for case.db and all reports")
	dbPath := fs.String("db", "", "Optional explicit SQLite DB path (defaults to <out-dir>/case.db)")
	overwriteDB := fs.Bool("overwrite", false, "Allow overwriting an existing database passed via --db")
	caseName := fs.String("name", "", "Optional case name (defaults to target basename)")
	playbookID := fs.String("playbook", "", "Optional playbook filter (supply-chain-ci, ai-agent-audit, dfir-host-net, electron-hardening)")
	policyPath := fs.String("policy", "", "Optional .casegraph.yml policy/suppression file")
	baselinePath := fs.String("baseline", "", "Optional baseline SQLite DB; fail-on-chain only gates on NEW risk")
	runTools := fs.Bool("run-tools", true, "Execute matching installed CLI tools automatically in parallel")
	skillsDir := fs.String("skills-dir", "", "Optional directory of additional YAML skills")
	corrDir := fs.String("correlations-dir", "", "Optional directory of additional YAML correlation rules")
	failOn := fs.String("fail-on-chain", "", "Exit 1 if any correlated chain (or new finding with --baseline) meets/exceeds CRITICAL, HIGH, MEDIUM, or LOW")
	window := fs.Duration("window", chains.DefaultWindow, "Max gap between dated facts bridged via shared observables (0 disables)")
	allowGeneric := fs.Bool("allow-generic-bridges", false, "Allow generic OS binaries (powershell.exe, cmd.exe, notepad.exe, etc.) to bridge chains")
	if err := fs.Parse(reorderAutoArgs(args)); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: casegraph auto [flags] <dir|file|archive.zip|archive.tar.gz|->")
		return 2
	}

	rawTarget := fs.Arg(0)
	var tmpDir string
	cleanup := func() {
		if tmpDir != "" {
			_ = os.RemoveAll(tmpDir)
		}
	}
	defer cleanup()

	var target string
	var origLabel string
	if rawTarget == "-" {
		td, err := os.MkdirTemp("", "casegraph-stdin-*")
		if err != nil {
			fmt.Fprintf(stderr, "auto: %v\n", err)
			return 1
		}
		tmpDir = td
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024*1024))
		if err != nil {
			fmt.Fprintf(stderr, "auto stdin: %v\n", err)
			return 1
		}
		inFile := filepath.Join(td, "stdin.dat")
		if err := os.WriteFile(inFile, data, 0o600); err != nil {
			fmt.Fprintf(stderr, "auto: %v\n", err)
			return 1
		}
		target = td
		origLabel = "stdin"
	} else {
		abs, err := filepath.Abs(rawTarget)
		if err != nil {
			fmt.Fprintf(stderr, "auto: %v\n", err)
			return 1
		}
		if _, err := os.Stat(abs); err != nil {
			fmt.Fprintf(stderr, "auto: target %s: %v\n", abs, err)
			return 1
		}
		origLabel = filepath.Base(abs)
		if archive.IsSupported(abs) {
			td, err := os.MkdirTemp("", "casegraph-archive-*")
			if err != nil {
				fmt.Fprintf(stderr, "auto: %v\n", err)
				return 1
			}
			tmpDir = td
			count, err := archive.ExtractSafe(abs, td)
			if err != nil {
				fmt.Fprintf(stderr, "auto: extract archive %s: %v\n", abs, err)
				return 1
			}
			fmt.Fprintf(stdout, "[ARCHIVE    ] extracted %d file(s) from %s\n", count, filepath.Base(abs))
			target = td
		} else {
			target = abs
		}
	}

	// Discover or load .casegraph.yml policy before choosing playbook/failOn defaults.
	var pol policy.Policy
	var hasPolicy bool
	var polFile string
	if *policyPath != "" {
		p, err := policy.Load(*policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "auto: %v\n", err)
			return 1
		}
		pol, hasPolicy, polFile = p, true, *policyPath
	} else if p, pf, found, err := policy.Discover(target); err != nil {
		fmt.Fprintf(stderr, "auto: %v\n", err)
		return 1
	} else if found {
		pol, hasPolicy, polFile = p, true, pf
	}
	if hasPolicy {
		if *playbookID == "" && pol.Playbook != "" {
			*playbookID = pol.Playbook
		}
		if *failOn == "" && pol.FailOnChain != "" {
			*failOn = pol.FailOnChain
		}
		fmt.Fprintf(stdout, "[POLICY     ] loaded %s\n", polFile)
	}

	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		fmt.Fprintf(stderr, "auto: mkdir %s: %v\n", *outDir, err)
		return 1
	}
	explicitDB := *dbPath != ""
	if !explicitDB {
		*dbPath = filepath.Join(*outDir, "case.db")
	} else if !*overwriteDB {
		if _, err := os.Stat(*dbPath); err == nil {
			fmt.Fprintf(stderr, "auto: refusing to overwrite existing database %s (pass --overwrite to replace)\n", *dbPath)
			return 2
		}
	}
	if *caseName == "" {
		*caseName = origLabel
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
	caseTargetLabel := target
	normalizeRoot := tmpDir != ""
	if fi, serr := os.Stat(target); serr == nil && fi.IsDir() {
		normalizeRoot = true
	}
	if tmpDir != "" {
		caseTargetLabel = origLabel
	}
	c, err := st.CreateOrGetCase(ctx, *caseName, caseTargetLabel, "auto")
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
		if normalizeRoot {
			normalizeDeltaPaths(&delta, target)
		}
		if rid, rerr := st.RecordSkillRun(ctx, store.SkillRun{
			CaseID: c.ID, SkillID: "builtin-inventory", SkillVersion: version,
			BinaryPath: "builtin", TargetPath: caseTargetLabel, Status: "FINDINGS", StdoutSHA256: msha,
		}); rerr == nil {
			if _, _, _, aerr := st.ApplyDelta(ctx, c.ID, rid, delta); aerr != nil {
				fmt.Fprintf(stderr, "auto: apply inventory delta: %v\n", aerr)
				return 1
			}
			for _, ef := range delta.EvidenceFiles {
				known[ef.Path] = ef.SHA256
				if normalizeRoot {
					known[redact.CleanTargetPath(filepath.Join(target, ef.Path))] = ef.SHA256
				}
			}
			fmt.Fprintf(stdout, "[INVENTORY  ] files=%d\n", len(delta.EvidenceFiles))
		}
	}

	// 2. Content-sniff every file and auto-import recognized tool reports.
	importedParsers := map[string]bool{}
	importedSARIFTools := map[string]bool{}
	files := discoverCandidateFiles(target, 5000)
	for _, fp := range files {
		if isWithinDir(fp, *outDir) {
			continue
		}
		head, herr := readHead(fp, 65536)
		if herr != nil {
			continue
		}
		res := sniff.Detect(fp, head)
		var raw []byte
		if (res.Kind != "report" || !skill.KnownParsers[res.ParserID]) && len(head) == 65536 {
			ext := strings.ToLower(filepath.Ext(fp))
			if ext == ".json" || ext == ".sarif" || ext == ".cdx" {
				if full, rerr := readHead(fp, 16<<20); rerr == nil && len(full) > 65536 {
					res = sniff.Detect(fp, full)
					raw = full
				}
			}
		}
		if res.Kind != "report" || !skill.KnownParsers[res.ParserID] {
			continue
		}
		if allowParsers != nil && !allowParsers[res.ParserID] {
			continue
		}
		if raw == nil {
			const maxAutoReportBytes = 64 << 20
			fi, serr := os.Stat(fp)
			if serr != nil || !fi.Mode().IsRegular() {
				continue
			}
			if fi.Size() > maxAutoReportBytes {
				fmt.Fprintf(stderr, "[WARN       ] skip oversized report %s (%d bytes > 64 MiB cap)\n", filepath.Base(fp), fi.Size())
				continue
			}
			var rerr error
			raw, rerr = os.ReadFile(fp)
			if rerr != nil {
				continue
			}
		}
		fsha, _ := store.HashFileSHA256(fp)
		normFP := fp
		if normalizeRoot {
			normFP = redact.StripBasePrefix(fp, target)
		}
		delta, perr := adapters.Parse(res.ParserID, raw, adapters.ParseContext{
			TargetPath: fp, OutputSHA256: fsha, KnownHashes: known,
		})
		if perr != nil {
			continue
		}
		if normalizeRoot {
			normalizeDeltaPaths(&delta, target)
		}
		status := "OK"
		if len(delta.Facts) > 0 {
			status = "FINDINGS"
		}
		rid, rerr := st.RecordSkillRun(ctx, store.SkillRun{
			CaseID: c.ID, SkillID: res.ParserID, BinaryPath: "auto-sniff",
			TargetPath: normFP, Status: status, StdoutSHA256: fsha,
			Args: []string{"auto-import", res.Format, normFP},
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
		if res.ParserID == "sarif" {
			var probe struct {
				Runs []struct {
					Tool struct {
						Driver struct {
							Name string `json:"name"`
						} `json:"driver"`
					} `json:"tool"`
				} `json:"runs"`
			}
			if json.Unmarshal(raw, &probe) == nil {
				for _, rn := range probe.Runs {
					if name := strings.ToLower(strings.TrimSpace(rn.Tool.Driver.Name)); name != "" {
						importedSARIFTools[name] = true
					}
				}
			}
		}
		fmt.Fprintf(stdout, "[AUTO-IMPORT] %-16s (%s) nodes=%d edges=%d facts=%d\n", res.ParserID, filepath.Base(fp), n, e, f)
	}

	// 3. Execute matching installed CLI collectors concurrently (single-writer commit to SQLite).
	if *runTools {
		type job struct {
			sp skill.Spec
			rt string
		}
		type jobResult struct {
			j     job
			res   skill.ExecResult
			delta store.GraphDelta
			perr  error
		}
		var jobs []job
		specs, serr := loadSpecs(*skillsDir)
		if serr == nil {
			for _, sp := range specs {
				if sp.Builtin || (allowSkills != nil && !allowSkills[sp.ID]) {
					continue
				}
				if sp.Parser == "sarif" {
					if importedSARIFTools[strings.ToLower(sp.ID)] {
						continue
					}
				} else if importedParsers[sp.Parser] {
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
						rdir := strings.TrimSpace(os.Getenv("HAYABUSA_RULES_DIR"))
						if rdir == "" {
							continue
						}
						runSp.Args = append(append([]string{}, sp.Args...), "-r", rdir)
						cdir := filepath.Join(rdir, "config")
						if _, e := os.Stat(cdir); e != nil {
							cdir = filepath.Join(filepath.Dir(rdir), "config")
						}
						if _, e := os.Stat(cdir); e == nil {
							runSp.Args = append(runSp.Args, "-c", cdir)
						}
					}
					if runSp.ID == "opengrep" {
						ogRules := strings.TrimSpace(os.Getenv("OPENGREP_RULES"))
						if ogRules == "" {
							continue
						}
						runSp.Args = append(append([]string{}, sp.Args...), "--config", ogRules)
					}
					jobs = append(jobs, job{sp: runSp, rt: rt})
				}
			}
		}

		if len(jobs) > 0 {
			workers := runtime.NumCPU()
			if workers > 4 {
				workers = 4
			}
			if workers < 1 {
				workers = 1
			}
			knownCopy := make(map[string]string, len(known))
			for k, v := range known {
				knownCopy[k] = v
			}
			jobCh := make(chan job, len(jobs))
			for _, j := range jobs {
				jobCh <- j
			}
			close(jobCh)
			results := make([]jobResult, 0, len(jobs))
			var mu sync.Mutex
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for j := range jobCh {
						r := skill.Run(ctx, j.sp, j.rt, *outDir)
						var d store.GraphDelta
						var pe error
						if r.Status == "OK" {
							localKnown := make(map[string]string, len(knownCopy))
							for k, v := range knownCopy {
								localKnown[k] = v
							}
							d, pe = adapters.Parse(j.sp.Parser, r.Output, adapters.ParseContext{
								TargetPath: j.rt, OutputSHA256: r.StdoutSHA256, KnownHashes: localKnown,
							})
						}
						mu.Lock()
						results = append(results, jobResult{j: j, res: r, delta: d, perr: pe})
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			sort.Slice(results, func(i, j int) bool {
				if results[i].j.sp.ID != results[j].j.sp.ID {
					return results[i].j.sp.ID < results[j].j.sp.ID
				}
				return results[i].j.rt < results[j].j.rt
			})
			for _, jr := range results {
				if jr.res.Status != "OK" {
					if jr.res.Status == "ERROR" || jr.res.Status == "TIMEOUT" {
						fmt.Fprintf(stderr, "[WARN       ] %-16s %s: %s\n", jr.j.sp.ID, jr.res.Status, jr.res.ErrorText)
					}
					continue
				}
				if jr.perr != nil {
					fmt.Fprintf(stderr, "[WARN       ] %-16s parse error: %v\n", jr.j.sp.ID, jr.perr)
					continue
				}
				status := "OK"
				if len(jr.delta.Facts) > 0 {
					status = "FINDINGS"
				}
				if normalizeRoot {
					normalizeDeltaPaths(&jr.delta, target)
				}
				normRT := jr.j.rt
				normArgs := jr.res.Args
				if normalizeRoot {
					normRT = redact.StripBasePrefix(jr.j.rt, target)
					normArgs = make([]string, len(jr.res.Args))
					for i, a := range jr.res.Args {
						normArgs[i] = redact.StripBasePrefix(a, target)
					}
				}
				rid, rerr := st.RecordSkillRun(ctx, store.SkillRun{
					CaseID: c.ID, SkillID: jr.j.sp.ID, SkillVersion: jr.j.sp.Version,
					BinaryPath: jr.res.BinaryPath, BinarySHA256: jr.res.BinarySHA256, Args: normArgs,
					TargetPath: normRT, Status: status, ExitCode: jr.res.ExitCode,
					StdoutSHA256: jr.res.StdoutSHA256, StderrSHA256: jr.res.StderrSHA256,
					StartedAt: jr.res.StartedAt, FinishedAt: jr.res.FinishedAt,
				})
				if rerr != nil {
					continue
				}
				n, e, f, aerr := st.ApplyDelta(ctx, c.ID, rid, jr.delta)
				if aerr != nil {
					fmt.Fprintf(stderr, "auto: apply %s delta: %v\n", jr.j.sp.ID, aerr)
					return 1
				}
				fmt.Fprintf(stdout, "[AUTO-RUN   ] %-16s nodes=%d edges=%d facts=%d\n", jr.j.sp.ID, n, e, f)
			}
		}
	}

	// 4. Correlate, apply .casegraph.yml expiring suppressions, and analyze attack chains.
	if err := runCorrelationPass(ctx, st, c.ID, *corrDir, stdout); err != nil {
		fmt.Fprintf(stderr, "auto: correlate: %v\n", err)
		return 1
	}

	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "auto: snapshot: %v\n", err)
		return 1
	}
	var polAudit policy.AuditResult
	if hasPolicy {
		snap, polAudit = policy.Apply(snap, pol, time.Now())
		// Recompute CORR-* facts strictly over surviving base facts so waived evidence
		// never leaves orphaned correlation chains tripping --fail-on-chain.
		if rules, rerr := correlate.LoadWithOverlay(correlations.FS, ".", *corrDir); rerr != nil {
			fmt.Fprintf(stderr, "auto: reload correlations for policy reconciliation: %v\n", rerr)
			return 1
		} else {
			skipRules := make(map[string]bool, len(polAudit.ActiveIgnoreRules))
			for _, rv := range polAudit.ActiveIgnoreRules {
				skipRules[rv] = true
			}
			snap = correlate.RecomputeSnapshotFacts(snap, rules, skipRules)
		}
		fmt.Fprintf(stdout, "[POLICY     ] active=%d suppressed=%d expired=%d missing_expiry=%d\n",
			polAudit.ActiveWaivers, polAudit.SuppressedCount, len(polAudit.ExpiredWaivers), polAudit.MissingExpiryCount)
		for _, exp := range polAudit.ExpiredWaivers {
			fmt.Fprintf(stdout, "  EXPIRED WAIVER: %s\n", exp)
		}
	}

	rep := chains.AnalyzeWithOptions(snap, chains.Options{Window: *window, AllowGenericBridges: *allowGeneric})

	var diffRep *diff.Report
	if *baselinePath != "" {
		bs, berr := store.OpenReadOnly(*baselinePath)
		if berr != nil {
			fmt.Fprintf(stderr, "auto: baseline open: %v\n", berr)
			return 1
		}
		bc, berr := bs.GetDefaultCase(ctx)
		if berr != nil {
			_ = bs.Close()
			fmt.Fprintf(stderr, "auto: baseline case: %v\n", berr)
			return 1
		}
		bSnap, serr := bs.GetSnapshot(ctx, bc.ID)
		_ = bs.Close()
		if serr != nil {
			fmt.Fprintf(stderr, "auto: baseline snapshot: %v\n", serr)
			return 1
		}
		dr := diff.Compare(bSnap, snap)
		diffRep = &dr
		unchanged := len(snap.Facts) - len(dr.NewFacts)
		if unchanged < 0 {
			unchanged = 0
		}
		fmt.Fprintf(stdout, "[BASELINE   ] new=%d resolved=%d unchanged=%d (new_crit=%d new_high=%d)\n",
			len(dr.NewFacts), len(dr.ResolvedFacts), unchanged, dr.NewCriticalCnt, dr.NewHighCnt)
	}

	// 5. Write full interop export bundle into out-dir (11 files incl. Sigma v2 YAML).
	exportFailed := false
	writeExport := func(name string, data []byte, werr error) {
		if werr != nil {
			fmt.Fprintf(stderr, "auto: export %s: %v\n", name, werr)
			exportFailed = true
			return
		}
		if err := os.WriteFile(filepath.Join(*outDir, name), data, 0o600); err != nil {
			fmt.Fprintf(stderr, "auto: write %s: %v\n", name, err)
			exportFailed = true
		}
	}
	b, e := export.ToHTML(snap, version)
	writeExport("report.html", b, e)
	b, e = export.ToBloodHoundOpenGraph(snap)
	writeExport("bloodhound-opengraph.json", b, e)
	b, e = export.ToATTACKNavigatorLayer(snap)
	writeExport("attack-navigator.json", b, e)
	b, e = export.ToSTIXBundle(snap, version)
	writeExport("case.stix.json", b, e)
	b, e = export.ToSigmaYAML(snap)
	writeExport("detected-sigma.yml", b, e)
	b, e = export.ToOCSFJSONL(snap, version)
	writeExport("case.ocsf.jsonl", b, e)
	b, e = export.ToSARIF(snap, version)
	writeExport("case.sarif.json", b, e)
	writeExport("case.dot", []byte(export.ToDOT(snap)), nil)
	writeExport("casegraph-report.md", []byte(export.ToMarkdown(snap)), nil)

	tlRep := timeline.Build(snap)
	sumDoc := map[string]any{
		"version": version,
		"summary": snap.Summary,
		"chains":  rep,
		"timeline": map[string]any{
			"observed_count": tlRep.ObservedCount,
			"undated_count":  tlRep.UndatedCount,
			"dwell_human":    tlRep.DwellHuman,
			"clusters":       tlRep.Clusters,
			"phases":         tlRep.Phases,
			"blind_spots":    tlRep.BlindSpots,
		},
		"policy":   polAudit,
		"baseline": diffRep,
	}
	sumBytes, sumErr := json.MarshalIndent(sumDoc, "", "  ")
	writeExport("summary.json", sumBytes, sumErr)
	if exportFailed {
		return 1
	}

	fmt.Fprintln(stdout, "")
	printChainsSummary(stdout, rep)
	fmt.Fprintf(stdout, "\nBundle written to %s (report.html, bloodhound-opengraph.json, attack-navigator.json, case.stix.json, detected-sigma.yml, case.ocsf.jsonl, case.sarif.json, case.dot, casegraph-report.md, summary.json, case.db)\n", *outDir)

	if *failOn != "" {
		thresh := sevThresholdRank(*failOn)
		if thresh == 0 && !strings.EqualFold(*failOn, "none") {
			fmt.Fprintf(stderr, "auto: invalid --fail-on-chain value %q (expected CRITICAL, HIGH, MEDIUM, LOW, or none)\n", *failOn)
			return 2
		}
		if thresh > 0 {
			if diffRep != nil {
				for _, nf := range diffRep.NewFacts {
					if sevThresholdRank(nf.Severity) >= thresh {
						fmt.Fprintf(stderr, "GATE FAILED (baseline): new fact %s has severity %s (>= %s)\n", nf.RuleID, nf.Severity, strings.ToUpper(*failOn))
						return 1
					}
				}
			} else {
				for _, ch := range rep.Chains {
					if ch.Correlated && sevThresholdRank(ch.Severity) >= thresh {
						fmt.Fprintf(stderr, "GATE FAILED: correlated chain %s has severity %s (>= %s)\n", ch.ID, ch.Severity, strings.ToUpper(*failOn))
						return 1
					}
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
		if ch.ScoreBreakdown != "" {
			fmt.Fprintf(w, "           why : %s\n", ch.ScoreBreakdown)
		}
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
			fmt.Fprintf(w, "  #%d %-26s (%s) disconnects %d/%d high-crit facts | bridge=%d | [%s] -> %s\n",
				i+1, cp.Label, cp.Kind, cp.Disconnected, cp.FactCount, cp.BridgeScore, strings.Join(cp.Collectors, ","), cp.Action)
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

func isWithinDir(child, parent string) bool {
	if strings.TrimSpace(child) == "" || strings.TrimSpace(parent) == "" {
		return false
	}
	absChild, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absParent, absChild)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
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
		"--policy": true, "-policy": true,
		"--baseline": true, "-baseline": true,
		"--skills-dir": true, "-skills-dir": true,
		"--correlations-dir": true, "-correlations-dir": true,
		"--fail-on-chain": true, "-fail-on-chain": true,
		"--window": true, "-window": true,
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

// normalizeDeltaPaths strips ephemeral extraction directories (archives / stdin)
// from evidence, node, edge, and fact paths so outputs and --baseline diffs are
// 100% reproducible across runs and hosts.
func normalizeDeltaPaths(d *store.GraphDelta, baseDir string) {
	isPathKind := func(k string) bool {
		return k == "file" || k == "workflow" || k == "agent_session" || k == "electron_app"
	}
	cleanBase := strings.TrimSuffix(redact.CleanTargetPath(baseDir), "/") + "/"
	scrubDetail := func(s string) string {
		if cleanBase == "/" || !strings.Contains(s, cleanBase) {
			return s
		}
		return strings.ReplaceAll(s, cleanBase, "")
	}
	for i := range d.EvidenceFiles {
		d.EvidenceFiles[i].Path = redact.StripBasePrefix(d.EvidenceFiles[i].Path, baseDir)
	}
	for i := range d.Nodes {
		if isPathKind(d.Nodes[i].Kind) {
			d.Nodes[i].Key = redact.StripBasePrefix(d.Nodes[i].Key, baseDir)
			// Avoid collapsing a root-dir electron_app node into a bare dir name when equal to baseDir.
			if strings.Contains(d.Nodes[i].Label, "/") || strings.Contains(d.Nodes[i].Label, `\`) {
				d.Nodes[i].Label = redact.StripBasePrefix(d.Nodes[i].Label, baseDir)
			}
		}
	}
	for i := range d.Edges {
		if isPathKind(d.Edges[i].SrcKind) {
			d.Edges[i].SrcKey = redact.StripBasePrefix(d.Edges[i].SrcKey, baseDir)
		}
		if isPathKind(d.Edges[i].DstKind) {
			d.Edges[i].DstKey = redact.StripBasePrefix(d.Edges[i].DstKey, baseDir)
		}
	}
	for i := range d.Facts {
		d.Facts[i].SourcePath = redact.StripBasePrefix(d.Facts[i].SourcePath, baseDir)
		d.Facts[i].Detail = scrubDetail(d.Facts[i].Detail)
		for j := range d.Facts[i].Links {
			if isPathKind(d.Facts[i].Links[j].Kind) {
				d.Facts[i].Links[j].Key = redact.StripBasePrefix(d.Facts[i].Links[j].Key, baseDir)
			}
		}
	}
}
