// Command packgo keeps the packages of a project healthy: it finds the
// vulnerable, malicious, unused, abandoned and outdated ones, and says what
// to do about them first.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/Aycan214/packgo/internal/audit"
	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/reporter"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/theme"
	"github.com/Aycan214/packgo/internal/tui"
	"github.com/Aycan214/packgo/internal/version"
)

// Exit codes, the same as in the other Larch tools.
const (
	exitOK          = 0
	exitGateFailed  = 1
	exitError       = 2 // also when nothing could be checked
	exitInterrupted = 130
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// isTerminal uses the console API, which is reliable for a double-clicked
// .exe where file-mode checks are not.
func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The output language: PACKGO_LANG, overridden by --lang (or the config).
	if err := i18n.SetLang(os.Getenv("PACKGO_LANG")); err != nil {
		return fail("PACKGO_LANG: %v", err)
	}
	if len(args) == 0 && isTerminal(os.Stdin) && isTerminal(os.Stdout) {
		offerInstall()
		if err := tui.Run(ctx, checkForTUI); err != nil {
			fail("%v", err)
			// Keep a double-clicked window open long enough to read it.
			fmt.Fprint(os.Stderr, "\nPress Enter to exit...")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			return exitError
		}
		return exitOK
	}
	if len(args) > 0 {
		switch args[0] {
		case "check":
			args = args[1:]
		case "why":
			return runWhy(ctx, args[1:])
		case "fix":
			return runFix(ctx, args[1:])
		case "undo":
			return runUndo(args[1:])
		case "rules":
			return runRules(args[1:])
		case "install":
			return runInstall()
		case "version":
			printVersion()
			return exitOK
		case "help":
			args = []string{"-h"}
		}
	}
	return runCheck(ctx, args)
}

// progress shows what is being done on a terminal, on one line that goes away.
func progress() (say func(string), done func()) {
	if !isTerminal(os.Stderr) {
		return func(string) {}, func() {}
	}
	return func(s string) { fmt.Fprintf(os.Stderr, "\r\x1b[K%s…", s) }, func() { fmt.Fprint(os.Stderr, "\r\x1b[K") }
}

func checkForTUI(ctx context.Context, path string) (*scanner.Report, error) {
	cfg, err := loadConfig("", path)
	if err != nil {
		return nil, err
	}
	var c checkFlags
	fs := c.define("packgo")
	if err := applyConfig(fs, cfg); err != nil {
		return nil, err
	}
	res, _, err := c.check(ctx, path, cfg)
	if err != nil {
		return nil, err
	}
	return res.Report, nil
}

// client asks the public services. Tests put a made-up world in its place.
var client *httpx.Client

// checkFlags are the flags that every command that checks a project has.
type checkFlags struct {
	only, skip, private, keep, allow, deny string
	cooldown, lang, config                 string
	offline, production                    bool
}

func (c *checkFlags) define(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.only, "only", "", "Comma-separated checks or rule IDs to run (see packgo rules)")
	fs.StringVar(&c.skip, "skip", "", "Comma-separated checks or rule IDs to skip")
	fs.StringVar(&c.private, "private", "", "Comma-separated package names that must not be looked up in public services; * stands for anything, e.g. @acme/*")
	fs.StringVar(&c.keep, "keep", "", "Comma-separated packages that count as used, e.g. because a tool loads them")
	fs.StringVar(&c.allow, "licenses-allow", "", "Comma-separated licenses (SPDX, e.g. MIT,Apache-2.0); a package with another one is reported")
	fs.StringVar(&c.deny, "licenses-deny", "", "Comma-separated licenses that must not be used, e.g. AGPL-3.0*")
	fs.StringVar(&c.cooldown, "cooldown", "3d", "Report installed releases younger than this, e.g. 7d or 12h; 0 turns it off")
	fs.BoolVar(&c.offline, "offline", false, "Send nothing: use only answers kept from earlier runs")
	fs.BoolVar(&c.production, "production", false, "Leave out packages that only development needs")
	fs.StringVar(&c.lang, "lang", "", "Report language: en (default) or tr (Turkish); PACKGO_LANG works too")
	fs.StringVar(&c.config, "config", "", "Config file (default: .packgo.yml in the project, if present)")
	return fs
}

// options checks the flags, before anything is read.
func (c *checkFlags) options(target string) (audit.Options, error) {
	opts := audit.Options{Target: target, Only: splitCSV(c.only), Skip: splitCSV(c.skip), Offline: c.offline, Production: c.production,
		Private: splitCSV(c.private), Keep: splitCSV(c.keep), Allow: splitCSV(c.allow), Deny: splitCSV(c.deny), Now: time.Now(), Client: client}
	if strings.TrimSpace(c.lang) != "" {
		if err := i18n.SetLang(c.lang); err != nil {
			return opts, fmt.Errorf("--lang: %v", err)
		}
	}
	var err error
	if opts.Cooldown, err = parseCooldown(c.cooldown); err != nil {
		return opts, err
	}
	if _, _, err := audit.Select(opts.Only, opts.Skip); err != nil {
		return opts, err
	}
	if info, err := os.Stat(target); err != nil {
		return opts, fmt.Errorf("%s does not exist", target)
	} else if !info.IsDir() {
		// A path to a manifest means the project around it.
		opts.Target = filepath.Dir(target)
	}
	return opts, nil
}

// parseCooldown reads "3d", "12h" or "0", which turns the check off.
func parseCooldown(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		if n, err := strconv.Atoi(days); err == nil && n >= 0 && n <= 3650 {
			return cooldown(time.Duration(n) * 24 * time.Hour), nil
		}
	} else if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return cooldown(d), nil
	}
	return 0, fmt.Errorf("--cooldown must be a time like 3d or 12h, got %q", s)
}

// cooldown keeps "off" apart from "not set", which means the default.
func cooldown(d time.Duration) time.Duration {
	if d == 0 {
		return -1
	}
	return d
}

// check runs the audit and applies the ignore entries.
func (c *checkFlags) check(ctx context.Context, target string, cfg *fileConfig) (*audit.Result, audit.Options, error) {
	opts, err := c.options(target)
	if err != nil {
		return nil, opts, err
	}
	say, done := progress()
	opts.Progress = say
	if cfg != nil {
		opts.Ignore = cfg.ignore
	}
	res, err := audit.Run(ctx, opts)
	done()
	if err != nil {
		return nil, opts, err
	}
	reporter.Localize(res.Report)
	for _, s := range res.Expired {
		fmt.Fprintf(os.Stderr, "Warning: the ignore entry for %s in %s expired on %s, so its findings are reported again\n", s.Rule, cfg.path, s.Until.Format("2006-01-02"))
	}
	for _, s := range res.Unused {
		fmt.Fprintf(os.Stderr, "Warning: the ignore entry for %s in %s matches nothing and can go\n", strings.TrimSpace(s.Rule+" "+s.URL), cfg.path)
	}
	return res, opts, nil
}

// parse reads flags and paths in any order: packgo . --fail-on high, or
// packgo --fail-on high . Then it adds what the config file sets. code is
// the exit code if stop is true.
func parse(fs *flag.FlagSet, c *checkFlags, args []string, usage func()) (paths []string, cfg *fileConfig, code int, stop bool) {
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				usage()
				return nil, nil, exitOK, true
			}
			return nil, nil, fail("%v (see packgo -h)", err), true
		}
		if rest = fs.Args(); len(rest) == 0 {
			break
		}
		paths, rest = append(paths, rest[0]), rest[1:]
	}
	return paths, nil, 0, false
}

func runCheck(ctx context.Context, args []string) int {
	var c checkFlags
	fs := c.define("packgo")
	failOn := fs.String("fail-on", "", "CI gate: exit 1 if a finding at or above this severity exists (info|low|medium|high|critical)")
	failUnfixed := fs.Bool("fail-on-unfixed", true, "Let vulnerabilities without a fixed version fail the gate too")
	minSeverity := fs.String("min-severity", "info", "Hide terminal findings below this severity (exported reports keep everything)")
	all := fs.Bool("all", false, "Show every step and finding in the terminal, with explanations")
	baselinePath := fs.String("baseline", "", "Previous packgo JSON report: known findings are marked and don't fail the gate")
	htmlPath := fs.String("html", "", "Write a standalone HTML report to this file")
	outputFormat := fs.String("output-format", "", "Comma-separated report formats: json,sarif,markdown,junit,html,gitlab (Code Quality),github (annotations, to stdout)")
	outputFile := fs.String("output-file", "", "File for a single --output-format, or '-' for stdout")
	outputDir := fs.String("output-dir", reporter.DefaultOutputDir, "Directory for reports when --output-file is not set")
	badgePath := fs.String("badge", "", "Write an SVG badge (score and verdict) to this file, e.g. for your README")
	githubSummary := fs.Bool("github-summary", false, "Append a Markdown summary to $GITHUB_STEP_SUMMARY (automatic when the variable is set)")
	fs.Bool("no-tui", false, "Accepted for compatibility with the other Larch tools; a check never opens the interactive view")
	showVersion := fs.Bool("version", false, "Print version and exit")
	fs.BoolVar(showVersion, "v", false, "Print version and exit")

	paths, cfg, code, stop := parse(fs, &c, args, func() { printUsage(os.Stdout, fs) })
	if stop {
		return code
	}
	if *showVersion {
		printVersion()
		return exitOK
	}
	if len(paths) > 1 {
		return fail("expected one project folder, got: %s", strings.Join(paths, " "))
	}
	target := "."
	if len(paths) == 1 {
		target = paths[0]
	}

	// Validate everything before reading the project.
	cfg, err := loadConfig(c.config, target)
	if err != nil {
		return fail("%v", err)
	}
	if err := applyConfig(fs, cfg); err != nil {
		return fail("%v", err)
	}
	gateEnabled, threshold := strings.TrimSpace(*failOn) != "", scanner.SeverityHigh
	if gateEnabled {
		if threshold, err = scanner.ParseSeverity(*failOn); err != nil {
			return fail("--fail-on: %v", err)
		}
	}
	minSev, err := scanner.ParseSeverity(*minSeverity)
	if err != nil {
		return fail("--min-severity: %v", err)
	}
	formats, err := reporter.ParseFormats(*outputFormat)
	if err != nil {
		return fail("%v", err)
	}
	if strings.TrimSpace(*outputFile) != "" && len(formats) != 1 {
		return fail("--output-file needs exactly one --output-format; use --output-dir for several")
	}
	summaryPath := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY"))
	if *githubSummary && summaryPath == "" {
		return fail("--github-summary was set but GITHUB_STEP_SUMMARY is empty")
	}
	var baseline map[string]bool
	if strings.TrimSpace(*baselinePath) != "" {
		if baseline, err = reporter.LoadBaseline(*baselinePath); err != nil {
			return fail("%v", err)
		}
	}

	res, _, err := c.check(ctx, target, cfg)
	if err != nil {
		return fail("%v", err)
	}
	rep := res.Report
	rep.ApplyBaseline(baseline)
	gates := scanner.Gates{Severity: scanner.EvaluateGate(rep, gateEnabled, threshold, *failUnfixed)}

	// When a report goes to stdout, everything for people moves to stderr so
	// `--output-file - | jq` reads valid JSON.
	toStdout := strings.TrimSpace(*outputFile) == "-"
	human := os.Stdout
	if toStdout {
		human = os.Stderr
	}
	st := theme.New(lipgloss.NewRenderer(human))
	reporter.RenderTerminal(human, st, rep, gates, reporter.TerminalOptions{Width: reporter.TerminalWidth(human), MinSeverity: minSev, All: *all})

	write := func(what, path string, data []byte, err error) {
		if err == nil {
			err = reporter.WriteFile(path, data)
		}
		if err != nil {
			code = fail("%s: %v", what, err)
			return
		}
		fmt.Fprintf(human, "%s written to %s\n", what, path)
	}
	if *badgePath != "" {
		write("Badge", *badgePath, reporter.RenderBadge(rep), nil)
	}
	if *htmlPath != "" {
		data, err := reporter.RenderHTML(rep, gates)
		write("HTML report", *htmlPath, data, err)
	}
	written, err := reporter.ExportReports(rep, gates, formats, *outputFile, *outputDir, os.Stdout)
	if err != nil {
		code = fail("%v", err)
	}
	for _, dest := range written {
		if dest != "stdout" {
			fmt.Fprintf(human, "Report written to %s\n", dest)
		}
	}
	if summaryPath != "" {
		if err := reporter.AppendGitHubStepSummary(rep, gates, summaryPath); err != nil {
			code = fail("%v", err)
		}
	}

	switch {
	case code != exitOK:
		return code
	case rep.Interrupted:
		fmt.Fprintln(os.Stderr, "Interrupted: the results above are partial.")
		return exitInterrupted
	case len(rep.Coverage.Manifests) == 0:
		// Finding nothing because nothing was read is not a pass.
		return fail("no package.json or go.mod found in %s", target)
	case !gates.Passed():
		return exitGateFailed
	}
	return exitOK
}

func runRules(args []string) int {
	if len(args) > 1 {
		return fail("usage: packgo rules [ID]")
	}
	for _, r := range audit.Rules() {
		if len(args) == 1 && args[0] != r.ID && args[0] != string(r.Category) {
			continue
		}
		if t, ok := i18n.Rule(r.ID); ok {
			r.Title, r.Description, r.Remediation = t.Title, t.Description, t.Remediation
		}
		fmt.Printf("%s  %s  [%s]\n", r.ID, strings.ToUpper(r.Severity.String()), r.Category.Label())
		fmt.Printf("  %s\n  %s\n  %s%s\n", r.Title, r.Description, i18n.T("Fix: "), r.Remediation)
		names := make([]string, 0, len(r.Equivalents))
		for tool, id := range r.Equivalents {
			names = append(names, tool+" "+id)
		}
		slices.Sort(names)
		if len(names) > 0 {
			fmt.Printf("  %s%s\n", i18n.T("Same rule elsewhere: "), strings.Join(names, ", "))
		}
		if len(args) == 1 && args[0] == r.ID {
			return exitOK
		}
	}
	if len(args) == 1 && !slices.ContainsFunc(audit.Rules(), func(r scanner.Rule) bool { return args[0] == string(r.Category) }) {
		return fail("no rule %q", args[0])
	}
	return exitOK
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", a...)
	return exitError
}

func printVersion() {
	fmt.Printf("packgo %s (by Larch Studios)\n", version.String())
}

func printUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, `packgo %s - keeps the packages of a project healthy (by Larch Studios)

Usage:
  packgo                          interactive mode (also: double-click packgo.exe)
  packgo [check] <folder> [flags] check a project (npm, Yarn, pnpm, Bun and Go)
  packgo . --fail-on high         CI gate: exit 1 on high/critical findings
  packgo why <package> [folder]   where a package comes from, who uses it, what is known about it
  packgo fix [folder]             show what can be repaired in package.json; --write does it
  packgo undo [folder]            take the last fix back
  packgo rules [ID]               list the rules, or explain one
  packgo install                  add packgo to your command line (user PATH)
  packgo version

Exit codes: 0 ok, 1 gate failed, 2 error or nothing could be checked, 130 interrupted.
Names and versions of public packages are looked up at OSV, deps.dev, the npm registry,
CISA and FIRST. Source code never leaves this computer; --offline sends nothing at all.

Flags:
`, version.String())
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}
