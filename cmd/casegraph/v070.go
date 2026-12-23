package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/fleet"
)

func cmdFleet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fleet", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "Output format: text, json, or md")
	if err := fs.Parse(reorderSimpleFlagArgs(args, map[string]bool{"--format": true, "-format": true})); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: casegraph fleet <dir|case1.db ...> [--format text|json|md]")
		return 2
	}
	var dbPaths []string
	seen := map[string]bool{}
	for _, a := range fs.Args() {
		fi, err := os.Stat(a)
		if err != nil {
			fmt.Fprintf(stderr, "fleet: %s: %v\n", a, err)
			return 1
		}
		if fi.IsDir() {
			found, derr := fleet.DiscoverDBs(a)
			if derr != nil {
				fmt.Fprintf(stderr, "fleet: scan %s: %v\n", a, derr)
				return 1
			}
			for _, p := range found {
				if !seen[p] {
					seen[p] = true
					dbPaths = append(dbPaths, p)
				}
			}
		} else if !seen[a] {
			seen[a] = true
			dbPaths = append(dbPaths, a)
		}
	}
	if len(dbPaths) == 0 {
		fmt.Fprintln(stderr, "fleet: no SQLite .db case files found")
		return 1
	}
	rep, err := fleet.Aggregate(context.Background(), dbPaths)
	if err != nil {
		fmt.Fprintf(stderr, "fleet: %v\n", err)
		return 1
	}
	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	case "md", "markdown":
		fmt.Fprint(stdout, fleet.FormatMarkdown(rep))
	default:
		fmt.Fprint(stdout, fleet.FormatText(rep))
	}
	return 0
}

func cmdPolicy(args []string, stdout, stderr io.Writer) int {
	sub := "init"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if sub != "init" {
		fmt.Fprintf(stderr, "policy: unknown subcommand %q (use init)\n", sub)
		return 2
	}
	fs := flag.NewFlagSet("policy init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", "", "Write starter policy to file (stdout if omitted)")
	playbook := fs.String("playbook", "supply-chain-ci", "Default playbook")
	failOn := fs.String("fail-on-chain", "HIGH", "Default CI gate severity")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	exp := time.Now().UTC().AddDate(0, 3, 0).Format("2006-01-02")
	tmpl := fmt.Sprintf(`# casegraph policy (unknown fields rejected; expired waivers stay active loudly)
version: 1
playbook: %s
fail_on_chain: %s

ignore_rules:
  # - value: ZIZMOR-UNPINNED-USES
  #   reason: temporary SHA pin migration
  #   expires: %s

ignore_paths:
  # - value: "*_test.go"
  #   reason: synthetic test fixtures
  #   expires: %s

ignore_secret_fps:
  # - value: "000000000000"
  #   reason: revoked canary fixture
  #   expires: %s
`, *playbook, *failOn, exp, exp, exp)

	if *outPath == "" {
		_, _ = io.WriteString(stdout, tmpl)
		return 0
	}
	if err := os.WriteFile(*outPath, []byte(tmpl), 0o600); err != nil {
		fmt.Fprintf(stderr, "policy init: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote starter policy to %s (review expiry %s)\n", *outPath, exp)
	return 0
}

func reorderSimpleFlagArgs(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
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
