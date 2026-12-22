// Package plan turns findings into a short list of steps: what to do first,
// with which command, and what that closes.
package plan

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/registry"
	"github.com/Aycan214/packgo/internal/rules"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
)

type planner struct {
	ctx   context.Context
	in    *rules.Input
	steps map[string]*scanner.Step
	order []string
	byID  map[string][]*inventory.Package // "eco name@version"
	// leaving maps packages that go away with an unused one to its step.
	leaving map[*inventory.Package]string
	weight  map[string]int
	open    []*problem // vulnerabilities that need another version
	behind  *scanner.Finding
	moves   []*move
	waiting []blocked
	// What the registry said, for the steps that ask it again and again.
	peerRanges map[string]map[string]string // by "name@version"
	releases   map[string][]registry.Release
}

// Build makes the plan. The findings get their commands from it too.
func Build(ctx context.Context, in *rules.Input, findings []scanner.Finding) []scanner.Step {
	p := &planner{ctx: ctx, in: in, steps: map[string]*scanner.Step{}, byID: map[string][]*inventory.Package{}, leaving: map[*inventory.Package]string{}, weight: map[string]int{}, peerRanges: map[string]map[string]string{}, releases: map[string][]registry.Release{}}
	for _, pkg := range in.Project.Packages("") {
		k := string(pkg.Ecosystem) + " " + pkg.ID()
		p.byID[k] = append(p.byID[k], pkg)
	}
	p.removals(findings)
	for i := range findings {
		p.finding(&findings[i])
	}
	p.vulns()
	p.waits()
	p.merge()
	var out []scanner.Step
	weights := map[string]int{}
	for _, k := range p.order {
		s := p.steps[k]
		slices.Sort(s.Fixes)
		s.Fixes = slices.Compact(s.Fixes)
		out = append(out, *s)
		weights[s.Action+s.Manifest+s.Package] = p.weight[k]
	}
	weight := func(s scanner.Step) int { return weights[s.Action+s.Manifest+s.Package] }
	slices.SortStableFunc(out, func(a, b scanner.Step) int {
		return cmp.Or(cmp.Compare(late(a), late(b)), cmp.Compare(b.Severity, a.Severity), cmp.Compare(weight(b), weight(a)), cmp.Compare(jumpSize(a.Jump), jumpSize(b.Jump)), cmp.Compare(a.Package, b.Package))
	})
	return out
}

// late steps are chores without a risk behind them, and waiting.
func late(s scanner.Step) int {
	switch {
	case s.Action == "wait":
		return 2
	case s.Severity == scanner.SeverityInfo:
		return 1
	}
	return 0
}

func jumpSize(j string) int { return slices.Index([]string{"", "patch", "minor", "major"}, j) }

func key(s scanner.Step) string { return s.Action + "\x00" + s.Manifest + "\x00" + s.Package }

var points = map[scanner.Severity]int{scanner.SeverityCritical: 40, scanner.SeverityHigh: 20, scanner.SeverityMedium: 8, scanner.SeverityLow: 3}

// add merges a step with an earlier one about the same package.
func (p *planner) add(s scanner.Step, f *scanner.Finding) *scanner.Step {
	k := key(s)
	old := p.steps[k]
	if old == nil {
		s.Severity = f.Severity
		old = &s
		p.steps[k] = old
		p.order = append(p.order, k)
	}
	old.Severity = max(old.Severity, f.Severity)
	if !slices.Contains(old.Fixes, f.Fingerprint) {
		old.Fixes = append(old.Fixes, f.Fingerprint)
		p.weight[k] += points[f.Severity]
	}
	return old
}

// merge turns "npm install a" and "npm install b" for the same reason into
// one step, and the same step in several places of the project as well.
func (p *planner) merge() {
	p.join(func(s *scanner.Step) string {
		if before, arg := cutLast(s.Command); (s.Action == "add" || s.Action == "move") && arg != "" {
			return s.Action + "\x00" + s.Manifest + "\x00" + s.Why + "\x00" + before
		}
		return ""
	}, func(into, s *scanner.Step) {
		_, arg := cutLast(s.Command)
		into.Command += " " + arg
		into.Packages = append(into.Packages, s.Package)
		into.To = ""
	})
	p.join(func(s *scanner.Step) string {
		switch {
		case s.Action == "upgrade" && s.Package == "Go":
			return "go\x00" + s.To
		case s.Action == "add":
			return "add\x00" + s.Package + "\x00" + s.To
		case s.Action == "relock":
			return "relock\x00" + s.Why
		}
		return ""
	}, func(into, s *scanner.Step) {
		into.Command += "\n" + s.Command
		if s.Action == "relock" {
			into.Packages = append(into.Packages, s.Package)
		}
	})
	for _, k := range p.order {
		s := p.steps[k]
		if len(s.Packages) < 2 || s.Action != "add" && s.Action != "move" && s.Action != "relock" {
			continue
		}
		s.Package = shorten(s.Packages)
		if s.Action == "add" {
			s.Why = i18n.T("the code imports them, but they are not declared")
		}
	}
}

// join puts steps with the same key into the first of them.
func (p *planner) join(same func(*scanner.Step) string, merge func(into, s *scanner.Step)) {
	first := map[string]string{}
	var order []string
	for _, k := range p.order {
		s := p.steps[k]
		id := same(s)
		if id == "" || first[id] == "" {
			first[id] = k
			order = append(order, k)
			continue
		}
		into := p.steps[first[id]]
		if len(into.Packages) == 0 && s.Package != into.Package {
			into.Packages = []string{into.Package}
		}
		merge(into, s)
		into.Severity = max(into.Severity, s.Severity)
		into.Fixes = append(into.Fixes, s.Fixes...)
		p.weight[first[id]] += p.weight[k]
	}
	p.order = order
}

func cutLast(command string) (before, arg string) {
	if i := strings.LastIndexByte(command, ' '); i > 0 && !strings.Contains(command, "\n") {
		return command[:i], command[i+1:]
	}
	return command, ""
}

// removals collects the unused packages: taking them out is one step per
// manifest, and it also closes the findings of what they bring along.
func (p *planner) removals(findings []scanner.Finding) {
	for _, m := range p.in.Project.Manifests {
		var names []string
		var fs []*scanner.Finding
		remove := map[*inventory.Dependency]bool{}
		for i := range findings {
			f := &findings[i]
			if f.RuleID != "hygiene.unused" && f.RuleID != "hygiene.unused-dev" || f.URL != m.Path || f.NeedsReview() || f.Package == nil {
				continue
			}
			for _, d := range m.Deps {
				if d.Line == f.Line && d.Real == f.Package.Name {
					remove[d] = true
					names = append(names, d.Name)
					fs = append(fs, f)
				}
			}
		}
		if len(names) == 0 {
			continue
		}
		slices.Sort(names)
		s := scanner.Step{Action: "remove", Package: shorten(names), Packages: names, Manifest: m.Path, Why: i18n.T("nothing in the project uses it")}
		if len(names) > 1 {
			s.Why = i18n.T("nothing in the project uses them")
		}
		if m.Ecosystem == inventory.Go {
			s.Command = rules.Tidy(m)
		} else {
			s.Command = rules.Remove(m, strings.Join(names, " "))
			gone := p.in.Graph.Brings(p.in.Project, remove)
			s.Removes = len(gone)
			for _, pkg := range gone {
				p.leaving[pkg] = key(s)
			}
		}
		for _, f := range fs {
			p.add(s, f)
		}
	}
}

func shorten(names []string) string {
	if len(names) <= 4 {
		return strings.Join(names, ", ")
	}
	return i18n.Tf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
}

func (p *planner) finding(f *scanner.Finding) {
	if f.Package == nil {
		p.other(f)
		return
	}
	pkgs := p.byID[f.Package.Ecosystem+" "+f.Package.ID()]
	if len(pkgs) > 0 {
		// Everything about a package that leaves is closed by that.
		k := p.leaving[pkgs[0]]
		if k != "" && !slices.ContainsFunc(pkgs, func(x *inventory.Package) bool { return p.leaving[x] == "" }) {
			p.steps[k].Fixes = append(p.steps[k].Fixes, f.Fingerprint)
			p.steps[k].Severity = max(p.steps[k].Severity, f.Severity)
			p.weight[k] += points[f.Severity]
			return
		}
	}
	m := p.manifest(f.URL)
	switch f.RuleID {
	case "malware.known", "malware.removed-version", "malware.unknown-name":
		if len(pkgs) == 0 {
			p.add(scanner.Step{Action: "remove", Package: f.Package.Name, Manifest: f.URL, Command: rules.Remove(m, f.Package.Name), Why: f.Evidence}, f)
			return
		}
		p.malware(f, pkgs[0])
	case "vuln.known", "vuln.exploited":
		if len(pkgs) > 0 && f.Severity > scanner.SeverityInfo {
			p.open = append(p.open, &problem{f: f, pkgs: pkgs, safe: p.in.Facts.Safe[facts.Query(pkgs[0])]})
		}
	case "vuln.go-version":
		if f.Fix != nil {
			to := f.Fix.Command[strings.LastIndex(f.Fix.Command, "go")+2:]
			p.add(scanner.Step{Action: "upgrade", Package: "Go", From: f.Package.Version, To: to, Jump: "patch", Manifest: f.URL, Command: f.Fix.Command, Why: f.Evidence}, f)
		}
	case "upkeep.deprecated":
		p.deprecated(f, pkgs)
	case "upkeep.retracted":
		if f.Fix != nil {
			to := f.Fix.Command[strings.LastIndex(f.Fix.Command, "@")+1:]
			p.add(scanner.Step{Action: "upgrade", Package: f.Package.Name, From: f.Package.Version, To: to, Jump: rules.Jump(inventory.Go, f.Package.Version, to), Manifest: f.URL, Command: f.Fix.Command, Why: i18n.T("the author withdrew the version")}, f)
		}
	case "hygiene.missing":
		if !f.NeedsReview() {
			p.add(scanner.Step{Action: "add", Package: f.Package.Name, To: f.Package.Version, Manifest: p.owner(f.URL), Command: command(f), Why: i18n.T("the code imports it, but it is not declared")}, f)
		}
	case "hygiene.dev-in-production", "hygiene.only-in-tests":
		why := i18n.T("production code uses it")
		if f.RuleID == "hygiene.only-in-tests" {
			why = i18n.T("only tests use it")
		}
		p.add(scanner.Step{Action: "move", Package: f.Package.Name, Manifest: f.URL, Command: command(f), Why: why}, f)
	}
}

func command(f *scanner.Finding) string {
	if f.Fix == nil {
		return ""
	}
	return f.Fix.Command
}

// other handles findings about a file or a list of packages.
func (p *planner) other(f *scanner.Finding) {
	switch f.RuleID {
	case "lockfile.missing", "lockfile.out-of-sync", "lockfile.untidy":
		p.add(scanner.Step{Action: "relock", Package: f.URL, Manifest: f.URL, Command: command(f), Why: f.Title}, f)
	case "upkeep.behind":
		p.behind = f
	}
}

func (p *planner) manifest(file string) *inventory.Manifest {
	for _, m := range p.in.Project.Manifests {
		if m.Path == file || m.Lock != nil && m.Lock.Path == file && m.Parent == nil {
			return m
		}
	}
	return p.in.Project.Manifests[0]
}

// owner is the manifest that a source file belongs to.
func (p *planner) owner(file string) string {
	best := ""
	for _, m := range p.in.Project.Manifests {
		if m.Ecosystem == inventory.NPM && (m.Dir == "" || strings.HasPrefix(file, m.Dir+"/")) && len(m.Path) >= len(best) {
			best = m.Path
		}
	}
	return best
}

func (p *planner) malware(f *scanner.Finding, pkg *inventory.Package) {
	roots := p.in.Graph.Roots(pkg)
	if len(roots) == 0 {
		roots = []*inventory.Package{pkg}
	}
	for _, root := range roots {
		at := p.in.Graph.Direct(root)
		if len(at) == 0 {
			continue
		}
		s := scanner.Step{Action: "remove", Package: pkg.Name, From: pkg.Version, Manifest: at[0].Manifest.Path, Why: f.Evidence, Command: rules.Remove(at[0].Manifest, at[0].Dep.Name)}
		if root != pkg {
			s.Via = root.Name
			s.Why = i18n.Tf("%s brings it along", root.ID())
		}
		p.add(s, f)
	}
}

func (p *planner) newest(eco inventory.Ecosystem, name string) string {
	if eco == inventory.NPM {
		return p.in.Facts.Current(p.ctx, name)
	}
	version, _ := p.in.Facts.Newest(eco, name)
	return version
}

func (p *planner) deprecated(f *scanner.Finding, pkgs []*inventory.Package) {
	if len(pkgs) == 0 {
		return
	}
	eco := pkgs[0].Ecosystem
	latest := p.newest(eco, f.Package.Name)
	at := p.in.Graph.Direct(pkgs[0])
	if len(at) == 0 {
		return
	}
	alive := false
	if v := p.in.Facts.Latest[f.Package.Name]; v != nil && eco == inventory.NPM {
		alive = v.Deprecated == ""
	}
	if alive && rules.Jump(eco, f.Package.Version, latest) != "" {
		for _, pkg := range pkgs {
			p.upgrade(&root{pkg: pkg}, &problem{f: f, pkgs: pkgs}, latest)
		}
		return
	}
	if strings.HasPrefix(f.Package.Name, "@types/") && strings.Contains(f.Evidence, "stub types") {
		// The package brings its own types today.
		c := rules.Remove(at[0].Manifest, at[0].Dep.Name)
		f.Fix = &scanner.Fix{Autofix: "review", Command: c}
		p.add(scanner.Step{Action: "remove", Package: at[0].Dep.Name, From: f.Package.Version, Manifest: at[0].Manifest.Path, Command: c, Why: i18n.T("the package itself brings its types along now")}, f)
		return
	}
	p.add(scanner.Step{Action: "replace", Package: f.Package.Name, From: f.Package.Version, Manifest: at[0].Manifest.Path, Why: f.Evidence}, f)
}

func fits(version, rng string) bool {
	rng = strings.TrimPrefix(rng, "npm:")
	if i := strings.LastIndexByte(rng, '@'); i > 0 {
		rng = rng[i+1:]
	}
	match, ok := semver.Satisfies(version, rng)
	return ok && match
}

func compare(a, b string) int { c, _ := semver.Compare(a, b); return c }

// lockOwner is the manifest next to a lock file.
func (p *planner) lockOwner(l *inventory.Lockfile) *inventory.Manifest {
	var best *inventory.Manifest
	for _, m := range p.in.Project.Manifests {
		if l.Serves(m) && (best == nil || len(m.Dir) < len(best.Dir)) {
			best = m
		}
	}
	return best
}
