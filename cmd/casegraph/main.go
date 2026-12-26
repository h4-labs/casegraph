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

	"github.com/h4-labs/casegraph/correlations"
	"github.com/h4-labs/casegraph/internal/adapters"
	"github.com/h4-labs/casegraph/internal/correlate"
	"github.com/h4-labs/casegraph/internal/diff"
	"github.com/h4-labs/casegraph/internal/export"
	"github.com/h4-labs/casegraph/internal/planner"
	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
	"github.com/h4-labs/casegraph/internal/timeline"
	"github.com/h4-labs/casegraph/internal/trace"
	"github.com/h4-labs/casegraph/internal/web"
	"github.com/h4-labs/casegraph/skills"
)

var version = "0.13.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "auto":
		return cmdAuto(args[1:], stdout, stderr)
	case "sniff":
		return cmdSniff(args[1:], stdout, stderr)
	case "chains":
		return cmdChains(args[1:], stdout, stderr)
	case "fleet":
		return cmdFleet(args[1:], stdout, stderr)
	case "policy":
		return cmdPolicy(args[1:], stdout, stderr)
	case "playbooks":
		return cmdPlaybooks(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "import":
		return cmdImport(args[1:], stdout, stderr)
	case "correlate":
		return cmdCorrelate(args[1:], stdout, stderr)
	case "timeline":
		return cmdTimeline(args[1:], stdout, stderr)
	case "diff":
		return cmdDiff(args[1:], stdout, stderr)
	case "trace":
		return cmdTrace(args[1:], stdout, stderr)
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
  casegraph auto      <dir|file|archive|-> [--out-dir casegraph-out] [--playbook <id>] [--policy .casegraph.yml] [--baseline prev.db] [--fail-on-chain HIGH]
  casegraph sniff     <file-or-dir|archive|->
  casegraph chains    --db case.db [--format text|json]
  casegraph fleet     <dir|db1 ...> [--format text|json|md]
  casegraph policy    init [--out .casegraph.yml]
  casegraph playbooks
  casegraph init      --db case.db --name <case> --target <path> [--notes "..."]
  casegraph run       --db case.db [--skill <id|all>] [--target <override>] [--skills-dir <dir>] [--auto-correlate=true]
  casegraph import    --db case.db --parser <id> --file <report> [--source <artifact>] [--auto-correlate=true]
  casegraph correlate --db case.db [--correlations-dir <dir>]
  casegraph timeline  --db case.db [--format text|json|md]
  casegraph diff      --before a.db --after b.db [--format text|json|md]
  casegraph trace     --db case.db --entity <kind:key|query> [--depth 2] [--format text|json]
  casegraph status    --db case.db [--format text|json]
  casegraph verify    --db case.db [--format text|json]
  casegraph export    --db case.db --format json|sarif|ocsf|stix|opengraph|navigator|sigma|dot|md|html [--out <file>]
  casegraph plan      --db case.db [--skills-dir <dir>] [--llm-url http://127.0.0.1:8080/v1 --llm-model fast-9b]
  casegraph skills    list|validate [--skills-dir <dir>]
  casegraph serve     --db case.db [--addr 127.0.0.1:8477] [--skills-dir <dir>]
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
	corrDir := fs.String("correlations-dir", "", "Optional directory of additional YAML correlation rules")
	autoCorr := fs.Bool("auto-correlate", true, "Run multi-tool correlation rules after collection")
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

			if sp.ID == "hayabusa" {
				if rdir := strings.TrimSpace(os.Getenv("HAYABUSA_RULES_DIR")); rdir != "" {
					spCopy := sp
					spCopy.Args = append(append([]string{}, sp.Args...), "-r", rdir)
					cdir := filepath.Join(rdir, "config")
					if _, serr := os.Stat(cdir); serr != nil {
						cdir = filepath.Join(filepath.Dir(rdir), "config")
					}
					if _, serr := os.Stat(cdir); serr == nil {
						spCopy.Args = append(spCopy.Args, "-c", cdir)
					}
					sp = spCopy
				}
			}
			if sp.ID == "opengrep" {
				if ogRules := strings.TrimSpace(os.Getenv("OPENGREP_RULES")); ogRules != "" {
					spCopy := sp
					spCopy.Args = append(append([]string{}, sp.Args...), "--config", ogRules)
					sp = spCopy
				}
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

	if *autoCorr {
		if err := runCorrelationPass(ctx, st, c.ID, *corrDir, stdout); err != nil {
			fmt.Fprintf(stderr, "run: correlate: %v\n", err)
			return 1
		}
	}
	return 0
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	parserID := fs.String("parser", "", "Adapter parser ID (e.g. mcp-diff, yara, ocsf-jsonl, hayabusa, zizmor, secretscan, tshark-tsv, agentir-leakcheck, asar-census, casegraph-jsonl)")
	filePath := fs.String("file", "", "Path to tool output file to import")
	sourcePath := fs.String("source", "", "Optional logical source artifact path")
	corrDir := fs.String("correlations-dir", "", "Optional directory of additional YAML correlation rules")
	autoCorr := fs.Bool("auto-correlate", true, "Run multi-tool correlation rules after import")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *parserID == "" || *filePath == "" {
		fmt.Fprintln(stderr, "import requires --parser and --file")
		return 2
	}
	if !skill.KnownParsers[*parserID] || *parserID == "builtin-inventory" {
		fmt.Fprintf(stderr, "import: unsupported parser %q\n", *parserID)
		return 2
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "import: %v\n", err)
		return 1
	}
	fileSHA, err := store.HashFileSHA256(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "import: hash %s: %v\n", *filePath, err)
		return 1
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "import: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "import: %v\n", err)
		return 1
	}
	src := *sourcePath
	if src == "" {
		src = *filePath
	}
	known := st.ListKnownEvidenceHashes(ctx, c.ID)
	delta, err := adapters.Parse(*parserID, raw, adapters.ParseContext{
		TargetPath:   src,
		OutputSHA256: fileSHA,
		KnownHashes:  known,
	})
	if err != nil {
		fmt.Fprintf(stderr, "import: parse %s: %v\n", *parserID, err)
		return 1
	}
	status := "OK"
	if len(delta.Facts) > 0 {
		status = "FINDINGS"
	}
	runID, err := st.RecordSkillRun(ctx, store.SkillRun{
		CaseID: c.ID, SkillID: *parserID, BinaryPath: "import", TargetPath: src,
		Status: status, StdoutSHA256: fileSHA, Args: []string{"import", *filePath},
	})
	if err != nil {
		fmt.Fprintf(stderr, "import: record run: %v\n", err)
		return 1
	}
	n, e, f, err := st.ApplyDelta(ctx, c.ID, runID, delta)
	if err != nil {
		fmt.Fprintf(stderr, "import: apply: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "[%-11s] import:%-14s nodes=%d edges=%d facts=%d\n", status, *parserID, n, e, f)
	if *autoCorr {
		if err := runCorrelationPass(ctx, st, c.ID, *corrDir, stdout); err != nil {
			fmt.Fprintf(stderr, "import: correlate: %v\n", err)
			return 1
		}
	}
	return 0
}

func cmdCorrelate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("correlate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	corrDir := fs.String("correlations-dir", "", "Optional directory of additional YAML correlation rules")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "correlate: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "correlate: %v\n", err)
		return 1
	}
	if err := runCorrelationPass(ctx, st, c.ID, *corrDir, stdout); err != nil {
		fmt.Fprintf(stderr, "correlate: %v\n", err)
		return 1
	}
	return 0
}

func runCorrelationPass(ctx context.Context, st *store.Store, caseID int64, corrDir string, stdout io.Writer) error {
	rules, err := correlate.LoadWithOverlay(correlations.FS, ".", corrDir)
	if err != nil {
		return err
	}
	snap, err := st.GetSnapshot(ctx, caseID)
	if err != nil {
		return err
	}
	delta := correlate.Evaluate(snap, rules, nil)
	if len(delta.Facts) == 0 {
		fmt.Fprintf(stdout, "[OK         ] %-20s 0 correlations across %d rule(s)\n", "correlate", len(rules))
		return nil
	}
	runID, err := st.RecordSkillRun(ctx, store.SkillRun{
		CaseID: caseID, SkillID: "correlate", SkillVersion: version,
		BinaryPath: "builtin", TargetPath: snap.Summary.Case.TargetPath,
		Status: "FINDINGS", StdoutSHA256: delta.Facts[0].EvidenceSHA256,
	})
	if err != nil {
		return err
	}
	_, _, added, err := st.ApplyDelta(ctx, caseID, runID, delta)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[FINDINGS   ] %-20s matched=%d new=%d (rules=%d)\n", "correlate", len(delta.Facts), added, len(rules))
	return nil
}

func cmdTimeline(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	format := fs.String("format", "text", "Output format: text, json, or md")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "timeline: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "timeline: %v\n", err)
		return 1
	}
	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "timeline: %v\n", err)
		return 1
	}
	tlRep := timeline.Build(snap)
	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(tlRep)
		return 0
	case "md", "markdown":
		fmt.Fprintf(stdout, "# Incident Timeline\n\n- Observed: `%d` | Undated: `%d`", tlRep.ObservedCount, tlRep.UndatedCount)
		if tlRep.DwellHuman != "" {
			fmt.Fprintf(stdout, " | Dwell: `%s`", tlRep.DwellHuman)
		}
		fmt.Fprint(stdout, "\n\n")
		for _, cl := range tlRep.Clusters {
			fmt.Fprintf(stdout, "- **C-%d**: `%s` -> `%s` (`%s`, `%d` event(s), max `%s`)\n",
				cl.ID, cl.Start, cl.End, cl.DwellHuman, cl.EventCount, cl.MaxSeverity)
		}
		if len(tlRep.BlindSpots) > 0 {
			fmt.Fprintln(stdout, "\n## Telemetry Blind Spots")
			for _, bs := range tlRep.BlindSpots {
				fmt.Fprintf(stdout, "- %s\n", bs)
			}
		}
		return 0
	}
	fmt.Fprintf(stdout, "TIMELINE: %d observed | %d undated | %d cluster(s)", tlRep.ObservedCount, tlRep.UndatedCount, len(tlRep.Clusters))
	if tlRep.DwellHuman != "" {
		fmt.Fprintf(stdout, " | dwell=%s", tlRep.DwellHuman)
	}
	fmt.Fprintln(stdout)
	for _, cl := range tlRep.Clusters {
		fmt.Fprintf(stdout, "  CLUSTER C-%d  %s .. %s  (%s | %d events | max=%s) %s\n",
			cl.ID, cl.Start, cl.End, cl.DwellHuman, cl.EventCount, cl.MaxSeverity, cl.TacticSequence)
	}
	if len(tlRep.BlindSpots) > 0 {
		fmt.Fprintln(stdout, "  BLIND SPOTS:")
		for _, bs := range tlRep.BlindSpots {
			fmt.Fprintf(stdout, "    - %s\n", bs)
		}
	}
	for _, ev := range tlRep.Events {
		tag := "OBS"
		if !ev.Observed {
			tag = "UND"
		}
		fmt.Fprintf(stdout, "%-20s [%s] [%-8s] %-16s %s (%s)\n", ev.Timestamp, tag, ev.Severity, ev.RuleID, ev.Title, ev.AnchorRef)
	}
	return 0
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	beforePath := fs.String("before", "", "Baseline SQLite case database")
	afterPath := fs.String("after", "", "Current SQLite case database")
	format := fs.String("format", "md", "Output format: json or md")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmtLow := strings.ToLower(strings.TrimSpace(*format))
	if fmtLow != "json" && fmtLow != "md" && fmtLow != "markdown" {
		fmt.Fprintf(stderr, "diff: invalid --format %q (expected json or md)\n", *format)
		return 2
	}
	if *beforePath == "" || *afterPath == "" {
		fmt.Fprintln(stderr, "diff requires --before and --after")
		return 2
	}
	sb, err := store.Open(*beforePath)
	if err != nil {
		fmt.Fprintf(stderr, "diff: before: %v\n", err)
		return 1
	}
	defer sb.Close()
	sa, err := store.Open(*afterPath)
	if err != nil {
		fmt.Fprintf(stderr, "diff: after: %v\n", err)
		return 1
	}
	defer sa.Close()
	ctx := context.Background()
	cb, err := sb.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "diff: before case: %v\n", err)
		return 1
	}
	ca, err := sa.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "diff: after case: %v\n", err)
		return 1
	}
	snapB, err := sb.GetSnapshot(ctx, cb.ID)
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return 1
	}
	snapA, err := sa.GetSnapshot(ctx, ca.ID)
	if err != nil {
		fmt.Fprintf(stderr, "diff: %v\n", err)
		return 1
	}
	rep := diff.Compare(snapB, snapA)
	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	default:
		fmt.Fprint(stdout, diff.FormatMarkdown(rep))
	}
	if rep.NewCriticalCnt > 0 || rep.NewHighCnt > 0 {
		return 1
	}
	return 0
}

func cmdTrace(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "casegraph.db", "Path to SQLite case database")
	entity := fs.String("entity", "", "Seed entity query (kind:key or substring)")
	depth := fs.Int("depth", 2, "Maximum BFS hop depth (0..6)")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*entity) == "" {
		fmt.Fprintln(stderr, "trace requires --entity <kind:key|query>")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return 1
	}
	defer st.Close()
	ctx := context.Background()
	c, err := st.GetDefaultCase(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return 1
	}
	snap, err := st.GetSnapshot(ctx, c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "trace: %v\n", err)
		return 1
	}
	res := trace.Build(snap, *entity, *depth)
	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	fmt.Fprint(stdout, trace.FormatText(res))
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
				ep := ef.Path
				if !filepath.IsAbs(ep) {
					ep = filepath.Join(target, ep)
				}
				if dirOnly {
					d := filepath.Dir(ep)
					if !seenDir[d] {
						seenDir[d] = true
						out = append(out, d)
					}
				} else {
					out = append(out, ep)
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
	format := fs.String("format", "json", "Output format: json, sarif, ocsf, stix, opengraph, navigator, sigma, dot, md, html")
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
	case "ocsf":
		out, err = export.ToOCSFJSONL(snap, version)
	case "stix":
		out, err = export.ToSTIXBundle(snap, version)
	case "opengraph", "bloodhound":
		out, err = export.ToBloodHoundOpenGraph(snap)
	case "navigator", "attack-navigator":
		out, err = export.ToATTACKNavigatorLayer(snap)
	case "sigma":
		out, err = export.ToSigmaYAML(snap)
	case "dot":
		out = []byte(export.ToDOT(snap))
	case "md", "markdown":
		out = []byte(export.ToMarkdown(snap))
	case "html":
		out, err = export.ToHTML(snap, version)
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
