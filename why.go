package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/reporter"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/theme"
)

// runWhy explains one package: where it comes from, who uses it, what is
// known about it and what to do.
func runWhy(ctx context.Context, args []string) int {
	var c checkFlags
	fs := c.define("packgo why")
	usage := func() {
		fmt.Printf("Usage: packgo why <package>[@version] [folder] [flags]\n\nFlags:\n")
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
	}
	paths, cfg, code, stop := parse(fs, &c, args, usage)
	if stop {
		return code
	}
	if len(paths) == 0 || len(paths) > 2 {
		return fail("usage: packgo why <package> [folder]")
	}
	target := "."
	if len(paths) == 2 {
		target = paths[1]
	}
	cfg, err := loadConfig(c.config, target)
	if err != nil {
		return fail("%v", err)
	}
	if err := applyConfig(fs, cfg); err != nil {
		return fail("%v", err)
	}
	res, _, err := c.check(ctx, target, cfg)
	if err != nil {
		return fail("%v", err)
	}
	name, version := paths[0], ""
	if i := strings.LastIndexByte(name, '@'); i > 0 {
		name, version = name[:i], name[i+1:]
	}
	st := theme.New(lipgloss.NewRenderer(os.Stdout))
	width := reporter.ClampWidth(reporter.TerminalWidth(os.Stdout), 100, 40)
	if res.Input == nil || res.Input.Facts == nil {
		return exitInterrupted
	}
	in, rep := res.Input, res.Report

	line := func(style lipgloss.Style, left int, text string) {
		fmt.Println(st.NewStyle().PaddingLeft(left).Width(width).Render(style.Render(text)))
	}
	found := false
	for _, pkg := range in.Project.Packages("") {
		if pkg.Name != name || version != "" && strings.TrimPrefix(pkg.Version, "v") != strings.TrimPrefix(version, "v") {
			continue
		}
		found = true
		fmt.Println()
		head := st.Title.Render(scanner.Clean(pkg.ID()))
		if pkg.Lock != nil {
			head += "  " + st.Muted.Render(pkg.Lock.Path)
		}
		fmt.Println(" " + head)
		if at := in.Facts.Infos[facts.Key(pkg)].Published; !at.IsZero() {
			line(st.Muted, 3, i18n.Tf("published %s", at.Format("2006-01-02")))
		}
		if latest, _ := in.Facts.Newest(pkg.Ecosystem, pkg.Name); latest != "" && latest != pkg.Version {
			line(st.Muted, 3, i18n.Tf("newest version: %s", latest))
		}
		if l := in.License(pkg); l != "" {
			line(st.Muted, 3, i18n.Tf("license: %s", scanner.Clean(l)))
		}
		if why, ok := in.Facts.Private[pkg]; ok {
			line(st.Warning, 3, i18n.Tf("not looked up in public services: %s", i18n.T(why)))
		}
		direct := in.Graph.Direct(pkg)
		for _, d := range direct {
			line(st.Text, 3, i18n.Tf("declared in %s (%s)", scanner.Place{File: d.Manifest.Path, Line: d.Dep.Line}.String(), string(d.Dep.Group)))
		}
		if len(direct) == 0 && pkg.Ecosystem == inventory.NPM {
			line(st.Text, 3, i18n.T("no manifest names it; other packages bring it along"))
		}
		// Every declared package that leads here, with the shortest chain.
		var chains []string
		for _, r := range in.Graph.Roots(pkg) {
			if r == pkg {
				continue
			}
			var ids []string
			for _, p := range in.Graph.Chain(r, pkg) {
				ids = append(ids, scanner.Clean(p.ID()))
			}
			chains = append(chains, strings.Join(ids, " → "))
		}
		slices.SortFunc(chains, func(a, b string) int { return len(a) - len(b) })
		for i, ch := range chains {
			if i == 10 {
				line(st.Muted, 5, i18n.Tf("… and %d more", len(chains)-i))
				break
			}
			line(st.Muted, 5, ch)
		}
	}
	declared := false
	for _, p := range rep.Packages {
		if p.Name != name {
			continue
		}
		declared = true
		fmt.Println()
		if len(p.UsedBy) > 0 {
			line(st.Title, 1, i18n.Tf("Used in %s", p.Manifest))
			for _, u := range p.UsedBy {
				line(st.Text, 3, u)
			}
		} else {
			line(st.Title, 1, i18n.Tf("PackGO found no use of it in %s", p.Manifest))
		}
	}
	if !found && !declared {
		return fail("%s is not in this project", name)
	}
	n := 0
	about := map[string]bool{}
	for _, f := range rep.Findings {
		if (f.Package == nil || f.Package.Name != name) && !slices.ContainsFunc(f.Packages, func(r scanner.PackageRef) bool { return r.Name == name }) {
			continue
		}
		about[f.Fingerprint] = true
		if n++; n == 1 {
			fmt.Println()
			line(st.Title, 1, i18n.T("Findings"))
		}
		fmt.Printf("  %s %s  %s\n", st.SeverityBadge(f.Severity), st.Text.Render(f.Title), st.Muted.Render(f.RuleID))
		line(st.Muted, 6, f.Evidence)
	}
	n = 0
	for _, s := range rep.Plan {
		if !slices.ContainsFunc(s.Fixes, func(id string) bool { return about[id] }) {
			continue
		}
		if n++; n == 1 {
			fmt.Println()
			line(st.Title, 1, i18n.T("What to do"))
		}
		line(st.Text, 3, reporter.StepTitle(s))
		if s.Command != "" {
			line(st.Success, 5, s.Command)
		}
	}
	fmt.Println()
	if rep.Interrupted {
		return exitInterrupted
	}
	return exitOK
}
