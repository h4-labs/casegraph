package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/h4-labs/casegraph/internal/adapters"
	"github.com/h4-labs/casegraph/internal/export"
	"github.com/h4-labs/casegraph/internal/planner"
	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
	"github.com/h4-labs/casegraph/internal/web"
	"github.com/h4-labs/casegraph/skills"
)

var version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "export":
		return cmdExport(args[1:], stdout, stderr)
	case "plan":
		return cmdPlan(args[1:], stdout, stderr)
	case "skills":
		return cmdSkills(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "casegraph %s\n", version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "casegraph: unknown subcommand %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `casegraph - local dual-graph evidence workbench (SQLite WAL, pure Go)

Usage:
  casegraph init    --db case.db --name <case> --target <path> [--notes "..."]
  casegraph run     --db case.db [--skill <id|all>] [--target <override>] [--skills-dir <dir>]
  casegraph status  --db case.db [--format text|json]
  casegraph verify  --db case.db [--format text|json]
  casegraph export  --db case.db --format json|sarif|dot|md [--out <file>]
  casegraph plan    --db case.db [--skills-dir <dir>] [--llm-url http://127.0.0.1:8080/v1 --llm-model fast-9b]
  casegraph skills  list|validate [--skills-dir <dir>]
  casegraph serve   --db case.db [--addr 127.0.0.1:8477] [--skills-dir <dir>]
  casegraph version`)
}

func loadSpecs(overlayDir string) ([]skill.Spec, error) {
	return skill.LoadWithOverlay(skills.FS, ".", overlayDir)
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	name := fs.String("name", "", "Case name")
	target := fs.String("target", "", "Evidence directory or file path")
	notes := fs.String("notes", "", "Optional case notes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || *target == "" {
		fmt.Fprintln(stderr, "init requires --name and --target")
		return 2
	}
	absTarget, err := filepath.Abs(*target)
	if err != nil {
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}
	if _, err := os.Stat(absTarget); err != nil {
		fmt.Fprintf(stderr, "init: target %s: %v\n", absTarget, err)
		return 1
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.CreateOrGetCase(ctx, *name, absTarget, *notes)
	if err != nil {
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}
	if err := st.SeedDefaultHypotheses(ctx, c.ID); err != nil {
		fmt.Fprintf(stderr, "init: seed hypotheses: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Initialized case %q (id=%d) -> %s\n", c.Name, c.ID, c.TargetPath)
	return 0
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	skillID := fs.String("skill", "all", "Skill ID to execute, or 'all'")
	targetOverride := fs.String("target", "", "Optional target path override")
	skillsDir := fs.String("skills-dir", "", "Optional directory of additional YAML skills")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	specs, err := loadSpecs(*skillsDir)
	if err != nil {
		fmt.Fprintf(stderr, "run: load skills: %v\n", err)
		return 1
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "run: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "run: no case found (run 'casegraph init' first): %v\n", err)
		return 1
	}
	target := c.TargetPath
	if *targetOverride != "" {
		abs, aerr := filepath.Abs(*targetOverride)
		if aerr != nil {
			fmt.Fprintf(stderr, "run: %v\n", aerr)
			return 1
		}
		target = abs
	}

	snap, _ := st.GetSnapshot(ctx, c.ID)
	hypByTitle := map[string]int64{}
	for _, h := range snap.Hypotheses {
		hypByTitle[h.Title] = h.ID
	}

	selected := make([]skill.Spec, 0, len(specs))
	for _, sp := range specs {
		if *skillID == "all" || sp.ID == *skillID {
			selected = append(selected, sp)
		}
	}
	if len(selected) == 0 {
		fmt.Fprintf(stderr, "run: unknown skill %q\n", *skillID)
		return 2
	}

	known := st.ListKnownEvidenceHashes(ctx, c.ID)
	caseDir := filepath.Dir(*dbPath)
	for _, sp := range selected {
		var hypPtr *int64
		if id, ok := hypByTitle[sp.Hypothesis]; ok {
			v := id
			hypPtr = &v
		}
		runTargets, skipReason := pickSkillTargets(sp, target, st, ctx, c.ID)
		if skipReason != "" {
			_, _ = st.RecordSkillRun(ctx, store.SkillRun{
				CaseID: c.ID, HypothesisID: hypPtr, SkillID: sp.ID, SkillVersion: sp.Version,
				TargetPath: target, Status: "SKIPPED", ErrorText: skipReason,
			})
			fmt.Fprintf(stdout, "[SKIPPED]     %-20s %s\n", sp.ID, skipReason)
			continue
		}

		for _, runTarget := range runTargets {
			if sp.Builtin && sp.Parser == "builtin-inventory" {
				delta, manifestSHA, berr := adapters.RunBuiltinInventory(runTarget, hypPtr)
				if berr != nil {
					_, _ = st.RecordSkillRun(ctx, store.SkillRun{
						CaseID: c.ID, HypothesisID: hypPtr, SkillID: sp.ID, SkillVersion: sp.Version,
						BinaryPath: "builtin", TargetPath: runTarget, Status: "ERROR", ExitCode: 1, ErrorText: berr.Error(),
					})
					fmt.Fprintf(stdout, "[ERROR]       %-20s %v\n", sp.ID, berr)
					continue
				}
				status := "OK"
				if len(delta.Facts) > 0 {
					status = "FINDINGS"
				}
				runID, err := st.RecordSkillRun(ctx, store.SkillRun{
					CaseID: c.ID, HypothesisID: hypPtr, SkillID: sp.ID, SkillVersion: sp.Version,
					BinaryPath: "builtin", TargetPath: runTarget, Status: status, StdoutSHA256: manifestSHA,
				})
				if err != nil {
					fmt.Fprintf(stderr, "run: record %s: %v\n", sp.ID, err)
					return 1
				}
				n, e, f, err := st.ApplyDelta(ctx, c.ID, runID, delta)
				if err != nil {
					fmt.Fprintf(stderr, "run: apply delta %s: %v\n", sp.ID, err)
					return 1
				}
				for _, ef := range delta.EvidenceFiles {
					known[ef.Path] = ef.SHA256
				}
				fmt.Fprintf(stdout, "[%-11s] %-20s evidence=%d nodes=%d edges=%d facts=%d\n", status, sp.ID, len(delta.EvidenceFiles), n, e, f)
				continue
			}

			res := skill.Run(ctx, sp, runTarget, caseDir)
			if res.Status != "OK" {
				_, _ = st.RecordSkillRun(ctx, store.SkillRun{
					CaseID: c.ID, HypothesisID: hypPtr, SkillID: sp.ID, SkillVersion: sp.Version,
					BinaryPath: res.BinaryPath, BinarySHA256: res.BinarySHA256, Args: res.Args,
					TargetPath: runTarget, Status: res.Status, ExitCode: res.ExitCode,
					StdoutSHA256: res.StdoutSHA256, StderrSHA256: res.StderrSHA256,
					ErrorText: res.ErrorText, StartedAt: res.StartedAt, FinishedAt: res.FinishedAt,
				})
				fmt.Fprintf(stdout, "[%-11s] %-20s %s\n", res.Status, sp.ID, res.ErrorText)
				if res.Status == "UNAVAILABLE" {
					break
				}
				continue
			}

			delta, perr := adapters.Parse(sp.Parser, res.Output, adapters.ParseContext{
				TargetPath:   runTarget,
				OutputSHA256: res.StdoutSHA256,
				HypothesisID: hypPtr,
				KnownHashes:  known,
			})
			if perr != nil {
				_, _ = st.RecordSkillRun(ctx, store.SkillRun{
					CaseID: c.ID, HypothesisID: hypPtr, SkillID: sp.ID, SkillVersion: sp.Version,
					BinaryPath: res.BinaryPath, BinarySHA256: res.BinarySHA256, Args: res.Args,
					TargetPath: runTarget, Status: "ERROR", ExitCode: res.ExitCode,
					StdoutSHA256: res.StdoutSHA256, StderrSHA256: res.StderrSHA256,
					ErrorText: "parse: " + perr.Error(), StartedAt: res.StartedAt, FinishedAt: res.FinishedAt,
				})
				fmt.Fprintf(stdout, "[ERROR]       %-20s parse: %v\n", sp.ID, perr)
				continue
			}

			status := "OK"
			if len(delta.Facts) > 0 {
				status = "FINDINGS"
			}
			runID, err := st.RecordSkillRun(ctx, store.SkillRun{
				CaseID: c.ID, HypothesisID: hypPtr, SkillID: sp.ID, SkillVersion: sp.Version,
				BinaryPath: res.BinaryPath, BinarySHA256: res.BinarySHA256, Args: res.Args,
				TargetPath: runTarget, Status: status, ExitCode: res.ExitCode,
				StdoutSHA256: res.StdoutSHA256, StderrSHA256: res.StderrSHA256,
				StartedAt: res.StartedAt, FinishedAt: res.FinishedAt,
			})
			if err != nil {
				fmt.Fprintf(stderr, "run: record %s: %v\n", sp.ID, err)
				return 1
			}
			n, e, f, err := st.ApplyDelta(ctx, c.ID, runID, delta)
			if err != nil {
				fmt.Fprintf(stderr, "run: apply %s: %v\n", sp.ID, err)
				return 1
			}
			fmt.Fprintf(stdout, "[%-11s] %-20s nodes=%d edges=%d facts=%d\n", status, sp.ID, n, e, f)
		}
	}
	return 0
}

func pickSkillTargets(sp skill.Spec, target string, st *store.Store, ctx context.Context, caseID int64) ([]string, string) {
	if len(sp.FileExts) == 0 {
		return []string{target}, ""
	}
	fi, err := os.Stat(target)
	if err != nil {
		return nil, err.Error()
	}
	hasExt := func(p string) bool {
		low := strings.ToLower(p)
		for _, ext := range sp.FileExts {
			if strings.HasSuffix(low, strings.ToLower(ext)) {
				return true
			}
		}
		return false
	}
	if !fi.IsDir() {
		if hasExt(target) {
			return []string{target}, ""
		}
		return nil, fmt.Sprintf("target does not match required extensions %v", sp.FileExts)
	}
	var out []string
	seenDir := map[string]bool{}
	dirOnly := len(sp.TargetTypes) == 1 && sp.TargetTypes[0] == "dir"
	snap, err := st.GetSnapshot(ctx, caseID)
	if err == nil {
		for _, ef := range snap.Evidence {
			if hasExt(ef.Path) {
				if dirOnly {
					d := filepath.Dir(ef.Path)
					if !seenDir[d] {
						seenDir[d] = true
						out = append(out, d)
					}
				} else {
					out = append(out, ef.Path)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Sprintf("no matching %v artifacts discovered in case inventory", sp.FileExts)
	}
	return out, ""
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	sum, err := st.GetSummary(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sum)
		return 0
	}
	fmt.Fprintf(stdout, "Case: %s (target: %s)\n", sum.Case.Name, sum.Case.TargetPath)
	fmt.Fprintf(stdout, "Evidence files: %d | Entities: %d | Edges: %d | Skill runs: %d | Anchored facts: %d\n",
		sum.EvidenceCount, sum.NodeCount, sum.EdgeCount, sum.RunCount, sum.FactCount)
	fmt.Fprintf(stdout, "Facts by severity: %v\n", sum.FactsBySev)
	fmt.Fprintf(stdout, "Runs by status:    %v\n", sum.RunsByStatus)
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 1
	}
	res, err := st.VerifyEvidence(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 1
	}
	bad := 0
	for _, v := range res {
		if v.Status != "OK" {
			bad++
		}
	}
	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		for _, v := range res {
			fmt.Fprintf(stdout, "[%-8s] %s\n", v.Status, v.Path)
		}
		fmt.Fprintf(stdout, "Verified %d file(s): %d OK, %d mismatch/missing\n", len(res), len(res)-bad, bad)
	}
	if bad > 0 {
		return 1
	}
	return 0
}

func cmdExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	format := fs.String("format", "json", "Output format: json, sarif, dot, md")
	outPath := fs.String("out", "", "Optional output file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "export: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "export: %v\n", err)
		return 1
	}
	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "export: %v\n", err)
		return 1
	}
	var out []byte
	switch strings.ToLower(*format) {
	case "json":
		out, err = export.ToJSON(snap)
	case "sarif":
		out, err = export.ToSARIF(snap, version)
	case "dot":
		out = []byte(export.ToDOT(snap))
	case "md", "markdown":
		out = []byte(export.ToMarkdown(snap))
	default:
		fmt.Fprintf(stderr, "export: unsupported format %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "export: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, out, 0o600); err != nil {
			fmt.Fprintf(stderr, "export: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Wrote %s (%d bytes)\n", *outPath, len(out))
		return 0
	}
	_, _ = stdout.Write(out)
	return 0
}

func cmdPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	skillsDir := fs.String("skills-dir", "", "Optional directory of additional YAML skills")
	llmURL := fs.String("llm-url", "", "Optional local OpenAI-compatible base URL (disabled by default)")
	llmModel := fs.String("llm-model", "fast-9b", "Model name for optional local LLM planner")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	specs, err := loadSpecs(*skillsDir)
	if err != nil {
		fmt.Fprintf(stderr, "plan: %v\n", err)
		return 1
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "plan: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "plan: %v\n", err)
		return 1
	}
	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "plan: %v\n", err)
		return 1
	}
	var recs []planner.Recommendation
	if *llmURL != "" {
		recs, err = planner.SuggestWithLocalLLM(ctx, *llmURL, *llmModel, snap, specs)
		if err != nil {
			fmt.Fprintf(stderr, "plan: llm error: %v\n", err)
			return 1
		}
	} else {
		recs = planner.RecommendDeterministic(snap, specs)
	}
	if len(recs) == 0 {
		fmt.Fprintln(stdout, "No additional collectors recommended.")
		return 0
	}
	for _, r := range recs {
		avail := "installed"
		if !r.Available {
			avail = "missing"
		}
		fmt.Fprintf(stdout, "[%-13s] %-20s (%s) %s\n", r.Source, r.SkillID, avail, r.Reason)
	}
	return 0
}

func cmdSkills(args []string, stdout, stderr io.Writer) int {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	fs := flag.NewFlagSet("skills", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skillsDir := fs.String("skills-dir", "", "Optional directory of additional YAML skills")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	specs, err := loadSpecs(*skillsDir)
	if err != nil {
		fmt.Fprintf(stderr, "skills %s: %v\n", sub, err)
		return 1
	}
	switch sub {
	case "validate":
		fmt.Fprintf(stdout, "Validated %d YAML skill specification(s).\n", len(specs))
		return 0
	case "list":
		for _, sp := range specs {
			bp := sp.ResolveBinary()
			state := "UNAVAILABLE"
			if bp != "" {
				state = "READY"
			}
			fmt.Fprintf(stdout, "%-20s %-18s %-11s %s\n", sp.ID, sp.Parser, state, sp.Name)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "skills: unknown subcommand %q (use list or validate)\n", sub)
		return 2
	}
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	addr := fs.String("addr", "127.0.0.1:8477", "Listen address (defaults to loopback)")
	skillsDir := fs.String("skills-dir", "", "Optional directory of additional YAML skills")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	specs, err := loadSpecs(*skillsDir)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	defer st.Close()
	c, err := st.GetDefaultCase(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	if !strings.HasPrefix(*addr, "127.0.0.1:") && !strings.HasPrefix(*addr, "localhost:") && !strings.HasPrefix(*addr, "[::1]:") {
		fmt.Fprintf(stderr, "warning: binding non-loopback address %s exposes local case data without authentication\n", *addr)
	}
	fmt.Fprintf(stdout, "Serving case %q on http://%s\n", c.Name, *addr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := web.ListenAndServe(ctx, web.Config{
		Store: st, CaseID: c.ID, Specs: specs, Version: version, Addr: *addr,
	}); err != nil && err.Error() != "http: Server closed" {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}
