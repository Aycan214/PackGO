package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/packgo/internal/audit"
	"github.com/Aycan214/packgo/internal/fixer"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/reporter"
	"github.com/Aycan214/packgo/internal/rules"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/theme"
)

// runFix shows, or writes, the repairs that need no package manager. After
// writing it checks the project again, and if that finds something new it
// puts the files back.
func runFix(ctx context.Context, args []string) int {
	var c checkFlags
	fs := c.define("packgo fix")
	write := fs.Bool("write", false, "Change the files; without it the changes are only shown")
	paths, _, code, stop := parse(fs, &c, args, func() {
		fmt.Print("Takes unused packages out of package.json, package-lock.json and go.mod, and moves\npackages that production needs out of devDependencies. It never runs a package manager.\n\n  packgo fix .          show the changes\n  packgo fix . --write  make them; packgo undo takes them back\n\nFlags:\n")
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
	})
	if stop {
		return code
	}
	if len(paths) > 1 {
		return fail("expected one project folder, got: %s", strings.Join(paths, " "))
	}
	target := "."
	if len(paths) == 1 {
		target = paths[0]
	}
	cfg, err := loadConfig(c.config, target)
	if err != nil {
		return fail("%v", err)
	}
	if err := applyConfig(fs, cfg); err != nil {
		return fail("%v", err)
	}
	res, opts, err := c.check(ctx, target, cfg)
	if err != nil {
		return fail("%v", err)
	}
	if res.Report.Interrupted {
		return exitInterrupted
	}
	if len(res.Report.Coverage.Manifests) == 0 {
		return fail("no package.json or go.mod found in %s", target)
	}
	set, err := fixer.Build(res, rules.Relock)
	if err != nil {
		return fail("%v", err)
	}
	st := theme.New(lipgloss.NewRenderer(os.Stdout))
	fmt.Println()
	for _, c := range set.Changes {
		title := c.Title()
		if c.Leaves > 1 {
			title += st.Muted.Render("  " + i18n.Tf("%d package(s) leave the lock file", c.Leaves))
		}
		fmt.Printf(" • %s\n   %s\n", title, st.Muted.Render(c.Finding.Evidence))
	}
	if len(set.Changes) > 0 {
		fmt.Println()
	}
	for _, e := range set.Edits {
		if strings.HasSuffix(e.Path, "package.json") || strings.HasSuffix(e.Path, "go.mod") {
			reporter.RenderDiff(os.Stdout, st, e.Path, string(e.Before), string(e.After))
		} else {
			fmt.Printf("%s  %s\n\n", st.Title.Render(e.Path), st.Muted.Render(i18n.Tf("%d line(s) less", strings.Count(string(e.Before), "\n")-strings.Count(string(e.After), "\n"))))
		}
	}
	// What a person has to decide or run stays in the plan.
	byHand := 0
	for _, s := range res.Report.Plan {
		if s.Action != "wait" && !slices.ContainsFunc(set.Changes, func(c fixer.Change) bool { return slices.Contains(s.Fixes, c.Finding.Fingerprint) }) {
			byHand++
		}
	}
	defer func() {
		if byHand > 0 {
			fmt.Println(st.Muted.Render(i18n.Tf("%d more step(s) need a decision or a package manager; packgo check lists them with their commands.", byHand)))
		}
	}()
	if len(set.Edits) == 0 {
		fmt.Println(i18n.T("Nothing that PackGO can repair by itself."))
		return exitOK
	}
	relock := func() {
		if len(set.Relock) > 0 {
			fmt.Println(i18n.T("Then bring the lock file in line:"))
			for _, r := range set.Relock {
				fmt.Println("  " + st.Success.Render(r))
			}
		}
	}
	if !*write {
		fmt.Println(i18n.T("Nothing was changed. packgo fix --write makes these changes."))
		relock()
		return exitOK
	}
	if err := fixer.Write(opts.Target, set.Edits, time.Now()); err != nil {
		return fail("%v", err)
	}
	worse, err := recheck(ctx, res, opts, set)
	if err != nil || len(worse) > 0 {
		if _, undo := fixer.Undo(opts.Target); undo != nil {
			return fail("%v", errors.Join(err, undo))
		}
		if err != nil {
			return fail("%v; the files are as they were", err)
		}
		fmt.Println(i18n.T("The check after the change found something new, so the files are as they were:"))
		for _, f := range worse {
			fmt.Printf("  %s  %s\n", f.Title, st.Muted.Render(f.Location()))
		}
		return exitError
	}
	fmt.Println(i18n.Tf("%d change(s) made in %d file(s), and the check after it found nothing new. packgo undo takes them back.", len(set.Changes), len(set.Edits)))
	relock()
	return exitOK
}

// recheck looks at the project again and returns what is new and matters.
func recheck(ctx context.Context, before *audit.Result, opts audit.Options, set *fixer.Set) ([]scanner.Finding, error) {
	say, done := progress()
	opts.Progress = say
	after, err := audit.Run(ctx, opts)
	done()
	if err != nil {
		return nil, err
	}
	if after.Report.Interrupted {
		return nil, context.Canceled
	}
	reporter.Localize(after.Report)
	known := map[string]bool{}
	for _, f := range before.Report.Findings {
		known[f.Fingerprint] = true
	}
	var worse []scanner.Finding
	for _, f := range after.Report.Findings {
		if known[f.Fingerprint] || f.NeedsReview() || f.Severity == scanner.SeverityInfo {
			continue
		}
		if len(set.Relock) > 0 && f.Category == scanner.CategoryLockfile {
			continue // the package manager still has to write its lock file
		}
		worse = append(worse, f)
	}
	return worse, nil
}

func runUndo(args []string) int {
	fs := flag.NewFlagSet("packgo undo", flag.ContinueOnError)
	lang := fs.String("lang", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		return fail("usage: packgo undo [folder]")
	}
	if *lang != "" {
		if err := i18n.SetLang(*lang); err != nil {
			return fail("--lang: %v", err)
		}
	}
	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	files, err := fixer.Undo(target)
	switch {
	case errors.Is(err, fixer.ErrNothing):
		fmt.Println(i18n.T("There is no fix to take back."))
		return exitOK
	case err != nil:
		return fail("%v", err)
	}
	for _, f := range files {
		fmt.Println(i18n.Tf("%s is as it was before the fix", f))
	}
	return exitOK
}
