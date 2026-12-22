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
}

// Build makes the plan. The findings get their commands from it too.
func Build(ctx context.Context, in *rules.Input, findings []scanner.Finding) []scanner.Step {
	p := &planner{ctx: ctx, in: in, steps: map[string]*scanner.Step{}, byID: map[string][]*inventory.Package{}, leaving: map[*inventory.Package]string{}, weight: map[string]int{}}
	for _, pkg := range in.Project.Packages("") {
		k := string(pkg.Ecosystem) + " " + pkg.ID()
		p.byID[k] = append(p.byID[k], pkg)
	}
	p.removals(findings)
	for i := range findings {
		p.finding(&findings[i])
	}
	var out []scanner.Step
	for _, k := range p.order {
		s := p.steps[k]
		slices.Sort(s.Fixes)
		s.Fixes = slices.Compact(s.Fixes)
		out = append(out, *s)
	}
	weight := func(s scanner.Step) int { return p.weight[key(s)] }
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
			p.vuln(f, pkgs)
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
		if m := p.manifest(f.URL); m != nil && m.Ecosystem == inventory.NPM {
			p.add(scanner.Step{Action: "refresh", Package: i18n.Tf("%d package(s)", len(f.Packages)), Manifest: f.URL, Command: rules.UpdateAll(m), Why: i18n.T("updates that should not break anything")}, f)
		}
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

func (p *planner) deprecated(f *scanner.Finding, pkgs []*inventory.Package) {
	if len(pkgs) == 0 {
		return
	}
	eco := pkgs[0].Ecosystem
	latest, _ := p.in.Facts.Newest(eco, f.Package.Name)
	at := p.in.Graph.Direct(pkgs[0])
	if len(at) == 0 {
		return
	}
	alive := false
	if v := p.in.Facts.Latest[f.Package.Name]; v != nil && eco == inventory.NPM {
		alive = v.Deprecated == ""
	}
	if jump := rules.Jump(eco, f.Package.Version, latest); alive && jump != "" {
		c := rules.Upgrade(at[0].Manifest, at[0].Dep, latest)
		f.Fix = &scanner.Fix{Autofix: "review", Command: c}
		p.add(scanner.Step{Action: "upgrade", Package: f.Package.Name, From: f.Package.Version, To: latest, Jump: jump, Manifest: at[0].Manifest.Path, Command: c, Why: i18n.T("the author gave this version up")}, f)
		return
	}
	p.add(scanner.Step{Action: "replace", Package: f.Package.Name, From: f.Package.Version, Manifest: at[0].Manifest.Path, Why: f.Evidence}, f)
}

// change is one thing to do in a manifest or lock file.
type change struct {
	action   string // upgrade, refresh or override
	manifest *inventory.Manifest
	dep      *inventory.Dependency
	pkg      *inventory.Package
	to       string
}

func (p *planner) vuln(f *scanner.Finding, pkgs []*inventory.Package) {
	pkg := pkgs[0]
	safe := p.in.Facts.Safe[facts.Query(pkg)]
	if safe == "" || f.Unfixed {
		p.add(scanner.Step{Action: "wait", Package: pkg.Name, From: pkg.Version, Manifest: f.URL, Why: i18n.T("no fixed version yet")}, f)
		return
	}
	if pkg.Ecosystem == inventory.Go {
		at := p.in.Graph.Direct(pkg)
		if len(at) == 0 {
			return
		}
		m, name := at[0].Manifest, at[0].Dep.Name
		c := rules.GoGet(m, name, safe)
		f.Fix = &scanner.Fix{Autofix: "review", Command: c}
		p.add(scanner.Step{Action: "upgrade", Package: name, From: pkg.Version, To: safe, Jump: rules.Jump(pkg.Ecosystem, pkg.Version, safe), Manifest: m.Path, Command: c, Why: f.Evidence}, f)
		return
	}
	var all []change
	for _, x := range pkgs {
		cs, ok := p.reach(x, safe, map[*inventory.Package]bool{}, 0)
		if !ok {
			m := p.lockOwner(x)
			cs = []change{{action: "override", manifest: m, pkg: x, to: safe}}
		}
		all = append(all, cs...)
	}
	for _, c := range all {
		s := scanner.Step{Action: c.action, Package: pkg.Name, From: pkg.Version, To: safe, Manifest: f.URL, Why: f.Evidence}
		if c.manifest != nil {
			s.Manifest = c.manifest.Path
		}
		switch c.action {
		case "upgrade":
			s.Package, s.From, s.To = c.dep.Name, c.pkg.Version, c.to
			s.Jump = rules.Jump(c.pkg.Ecosystem, c.pkg.Version, c.to)
			s.Command = rules.Upgrade(c.manifest, c.dep, c.to)
			if c.pkg.Name != pkg.Name {
				s.Why = i18n.Tf("it brings %s along; the newest version no longer needs the vulnerable one", pkg.ID())
			}
		case "refresh":
			s.Jump = rules.Jump(c.pkg.Ecosystem, c.pkg.Version, c.to)
			s.Package, s.From, s.To = c.pkg.Name, c.pkg.Version, c.to
			s.Command = rules.Refresh(c.manifest, c.pkg.Name, p.rootName(c.pkg))
			s.Manifest = c.pkg.Lock.Path
		case "override":
			s.Jump = rules.Jump(c.pkg.Ecosystem, c.pkg.Version, c.to)
			s.Command = rules.Override(c.manifest, c.pkg.Name, c.to)
			s.Why = i18n.Tf("%s asks for the vulnerable version and no release of it asks for a newer one", p.parentName(c.pkg))
		}
		old := p.add(s, f)
		// The same package can need a higher version for another finding.
		if compare(old.To, s.To) < 0 {
			old.To, old.Jump, old.Command = s.To, s.Jump, s.Command
		}
		if f.Fix == nil {
			f.Fix = &scanner.Fix{Autofix: "review", Command: old.Command}
		}
	}
}

func compare(a, b string) int { c, _ := semver.Compare(a, b); return c }

// reach finds what has to change so that a package can move to a version. ok
// is false if a parent insists on the old one.
func (p *planner) reach(pkg *inventory.Package, want string, busy map[*inventory.Package]bool, depth int) (out []change, ok bool) {
	if busy[pkg] || depth > 6 || p.ctx.Err() != nil {
		return nil, false
	}
	busy[pkg] = true
	defer delete(busy, pkg)
	refresh := false
	for _, d := range p.in.Graph.Direct(pkg) {
		if d.Dep.Group == inventory.Peer {
			continue
		}
		if fits(want, d.Dep.Range) {
			refresh = true
			continue
		}
		out = append(out, change{"upgrade", d.Manifest, d.Dep, pkg, want})
	}
	for _, up := range p.in.Graph.Parents(pkg) {
		if fits(want, up.Edge.Range) {
			refresh = true
			continue
		}
		// Does the parent's newest version still ask for the old one?
		latest := p.latest(up.Package.Name)
		if latest == nil || compare(latest.Version, up.Package.Version) <= 0 {
			return nil, false
		}
		if rng, needs := latest.Deps[pkg.Name]; needs && !p.allows(pkg.Name, rng, want) {
			return nil, false
		}
		more, good := p.reach(up.Package, latest.Version, busy, depth+1)
		if !good {
			return nil, false
		}
		out = append(out, more...)
	}
	if refresh {
		out = append(out, change{"refresh", p.lockOwner(pkg), nil, pkg, want})
	}
	return out, len(out) > 0
}

func fits(version, rng string) bool {
	rng = strings.TrimPrefix(rng, "npm:")
	if i := strings.LastIndexByte(rng, '@'); i > 0 {
		rng = rng[i+1:]
	}
	match, ok := semver.Satisfies(version, rng)
	return ok && match
}

// allows reports whether a range picks a version that is not older than want.
func (p *planner) allows(name, rng, want string) bool {
	if fits(want, rng) {
		return true
	}
	releases, err := p.in.Facts.Client.Releases(p.ctx, inventory.NPM, name)
	if err != nil {
		return false
	}
	x, ok := semver.ParseRange(rng)
	if !ok {
		return false
	}
	var versions []string
	for _, r := range releases {
		versions = append(versions, r.Version)
	}
	best := x.Max(versions)
	return best != "" && compare(best, want) >= 0
}

func (p *planner) latest(name string) *registry.NPMVersion {
	if v := p.in.Facts.Latest[name]; v != nil {
		return v
	}
	v, err := p.in.Facts.Client.NPMVersion(p.ctx, name, "latest")
	if err != nil {
		return nil
	}
	p.in.Facts.Latest[name] = v
	return v
}

func (p *planner) lockOwner(pkg *inventory.Package) *inventory.Manifest {
	var best *inventory.Manifest
	for _, m := range p.in.Project.Manifests {
		if m.Lock == pkg.Lock && (best == nil || len(m.Dir) < len(best.Dir)) {
			best = m
		}
	}
	return best
}

func (p *planner) rootName(pkg *inventory.Package) string {
	if path := p.in.Graph.Path(pkg); len(path) > 0 {
		return path[0].Name
	}
	return pkg.Name
}

func (p *planner) parentName(pkg *inventory.Package) string {
	if ups := p.in.Graph.Parents(pkg); len(ups) > 0 {
		return ups[0].Package.ID()
	}
	return pkg.ID()
}
