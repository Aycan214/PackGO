package plan

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/rules"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
)

// problem is a vulnerable package version.
type problem struct {
	f     *scanner.Finding
	pkgs  []*inventory.Package // every copy, in every lock file
	safe  string
	roots []*root
}

// root is a declared npm package that brings vulnerable ones along, or is
// one.
type root struct {
	pkg     *inventory.Package
	safe    string    // if it is vulnerable itself
	options []*option // from the smallest step to the biggest
	choice  int
}

// option is a version the root could move to.
type option struct {
	version string
	inRange bool
	tree    map[string][]string // what a fresh install of it brings; nil if unknown
}

// vulns finds the few steps that close most vulnerabilities. Most of them sit
// in packages nobody declared, so the question is always what the declared
// packages bring along at another version. deps.dev knows these trees, and
// OSV what is vulnerable in them.
func (p *planner) vulns() {
	var npm []*problem
	var gomods []*problem
	for _, x := range p.open {
		switch {
		case x.pkgs[0].Ecosystem != inventory.Go:
			npm = append(npm, x)
		case x.safe == "" || x.f.Unfixed:
			p.wait(x)
		default:
			gomods = append(gomods, x)
		}
	}
	p.goModules(gomods)
	p.npmPackages(npm)
}

func (p *planner) wait(x *problem) {
	p.add(scanner.Step{Action: "wait", Package: x.f.Package.Name, From: x.f.Package.Version, Manifest: x.f.URL, Why: i18n.T("no fixed version yet")}, x.f)
}

// goModules moves the modules of one go.mod together.
func (p *planner) goModules(list []*problem) {
	byManifest := map[*inventory.Manifest][]*problem{}
	names := map[*problem]string{}
	for _, x := range list {
		for _, pkg := range x.pkgs {
			for _, d := range p.in.Graph.Direct(pkg) {
				byManifest[d.Manifest] = append(byManifest[d.Manifest], x)
				names[x] = d.Dep.Name
			}
		}
	}
	for _, m := range p.in.Project.Manifests {
		xs := byManifest[m]
		if len(xs) == 0 {
			continue
		}
		var mods, args []string
		jump := ""
		for _, x := range xs {
			c := rules.GoGet(m, names[x]+"@"+x.safe)
			x.f.Fix = &scanner.Fix{Autofix: "review", Command: c}
			mods = append(mods, names[x])
			args = append(args, names[x]+"@"+x.safe)
			if j := rules.Jump(inventory.Go, x.pkgs[0].Version, x.safe); jumpSize(j) > jumpSize(jump) {
				jump = j
			}
		}
		s := scanner.Step{Action: "upgrade", Package: shorten(mods), Jump: jump, Manifest: m.Path, Command: rules.GoGet(m, args...), Why: xs[0].f.Evidence}
		if len(xs) == 1 {
			s.From, s.To = xs[0].pkgs[0].Version, xs[0].safe
		} else {
			s.Packages = mods
			s.Why = i18n.T("fixed versions of vulnerable modules")
		}
		for _, x := range xs {
			p.add(s, x.f)
		}
	}
}

func (p *planner) npmPackages(list []*problem) {
	roots := map[*inventory.Package]*root{}
	var all []*root
	wanted := map[string]bool{} // names of vulnerable packages
	for _, x := range list {
		wanted[x.pkgs[0].Name] = true
		for _, pkg := range x.pkgs {
			for _, r := range p.in.Graph.Roots(pkg) {
				if p.leaving[r] != "" {
					continue // it is unused and goes away
				}
				if roots[r] == nil {
					roots[r] = &root{pkg: r}
					all = append(all, roots[r])
				}
				if r.Name == pkg.Name && compare(x.safe, roots[r].safe) > 0 {
					roots[r].safe = x.safe
				}
				if !slices.Contains(x.roots, roots[r]) {
					x.roots = append(x.roots, roots[r])
				}
			}
		}
	}
	_ = httpx.Each(p.ctx, len(all), func(i int) error { p.options(all[i]); return nil })

	// Which of the new versions are vulnerable themselves?
	asked := map[advisory.Query]bool{}
	for _, r := range all {
		for _, o := range r.options {
			for name := range wanted {
				for _, v := range o.tree[name] {
					asked[advisory.Query{Eco: inventory.NPM, Name: name, Version: v}] = true
				}
			}
		}
	}
	bad, err := p.in.Facts.Lookup(p.ctx, slices.Collect(maps.Keys(asked)))
	fixes := func(r *root, o *option, x *problem) bool {
		name := x.pkgs[0].Name
		versions := o.tree[name]
		if o.tree == nil {
			if r.pkg.Name != name {
				return false
			}
			versions = []string{o.version}
		}
		return !slices.ContainsFunc(versions, func(v string) bool {
			if err != nil || o.tree == nil {
				return x.safe == "" || compare(v, x.safe) < 0
			}
			return slices.ContainsFunc(bad[advisory.Query{Eco: inventory.NPM, Name: name, Version: v}], func(b *advisory.Vuln) bool {
				return b.Malware || slices.ContainsFunc(x.f.Advisories, func(a scanner.Advisory) bool { return a.ID == b.ID && (b.Fixed != "" || x.safe == "") })
			})
		})
	}
	// The smallest step of every root that closes a problem, or -1.
	step := func(r *root, x *problem) int {
		return slices.IndexFunc(r.options, func(o *option) bool { return fixes(r, o, x) })
	}
	solvable := func(x *problem) bool {
		return len(x.roots) > 0 && !slices.ContainsFunc(x.roots, func(r *root) bool { return step(r, x) < 0 })
	}
	for _, x := range list {
		if p.allowed(x) || !solvable(x) {
			continue
		}
		for _, r := range x.roots {
			r.choice = max(r.choice, step(r, x))
		}
	}
	var refreshed, forced []*problem
	for _, x := range list {
		if p.allowed(x) {
			refreshed = append(refreshed, x)
			continue
		}
		// A bigger step for another problem can bring this one back.
		var moved []*root
		closed := len(x.roots) > 0
		for _, r := range x.roots {
			if len(r.options) == 0 || !fixes(r, r.options[r.choice], x) {
				closed = false
			} else if !r.options[r.choice].inRange {
				moved = append(moved, r)
			}
		}
		switch {
		case !closed:
			forced = append(forced, x)
		case len(moved) == 0:
			refreshed = append(refreshed, x)
		}
		if closed {
			for _, r := range moved {
				p.upgrade(r, x, r.options[r.choice].version)
			}
		}
	}
	p.refresh(refreshed)
	p.override(forced)
}

// upgrade is a step per manifest that declares the package.
func (p *planner) upgrade(r *root, x *problem, to string) {
	own := r.pkg.Name == x.pkgs[0].Name
	for _, d := range p.in.Graph.Direct(r.pkg) {
		if d.Dep.Group == inventory.Peer {
			continue
		}
		s := scanner.Step{Action: "upgrade", Package: d.Dep.Name, From: r.pkg.Version, To: to, Jump: rules.Jump(inventory.NPM, r.pkg.Version, to), Manifest: d.Manifest.Path, Command: rules.Upgrade(d.Manifest, d.Dep, to), Why: i18n.T("it brings vulnerable packages along that the new version doesn't need")}
		if own {
			s.Why = x.f.Evidence
		}
		old := p.add(s, x.f)
		if own {
			old.Why = s.Why // its own vulnerability is the better reason
		}
		if x.f.Fix == nil {
			x.f.Fix = &scanner.Fix{Autofix: "review", Command: s.Command}
		}
	}
}

// options collects the versions a root can move to: the newest its declared
// range allows, the newest of the same major version, and the newest at all.
func (p *planner) options(r *root) {
	if _, private := p.in.Facts.Private[r.pkg]; private {
		return
	}
	releases, err := p.in.Facts.Client.Releases(p.ctx, inventory.NPM, r.pkg.Name)
	if err != nil {
		return
	}
	latest, _ := p.in.Facts.Newest(inventory.NPM, r.pkg.Name)
	have, _ := semver.Parse(r.pkg.Version)
	inRange, sameMajor := r.pkg.Version, r.pkg.Version
	for _, x := range releases {
		v, ok := semver.Parse(x.Version)
		if !ok || v.Pre != "" || latest != "" && compare(x.Version, latest) > 0 {
			continue
		}
		if v.Major == have.Major && compare(x.Version, sameMajor) > 0 {
			sameMajor = x.Version
		}
		all := true
		for _, d := range p.in.Graph.Direct(r.pkg) {
			all = all && (d.Dep.Group == inventory.Peer || fits(x.Version, d.Dep.Range))
		}
		if all && compare(x.Version, inRange) > 0 {
			inRange = x.Version
		}
	}
	for _, version := range []string{inRange, r.safe, sameMajor, latest} {
		if version == "" || slices.ContainsFunc(r.options, func(o *option) bool { return o.version == version }) || len(r.options) > 0 && compare(version, r.pkg.Version) <= 0 {
			continue
		}
		o := &option{version: version, inRange: compare(version, inRange) <= 0}
		// deps.dev needs a while for the newest releases; the one before
		// brings nearly the same.
		older := []string{version}
		for _, x := range releases {
			if j := rules.Jump(inventory.NPM, x.Version, version); compare(x.Version, version) < 0 && (j == "patch" || j == "minor") && !facts.Prerelease(inventory.NPM, x.Version) {
				older = append(older, x.Version)
			}
		}
		slices.SortFunc(older, func(a, b string) int { return compare(b, a) })
		for _, v := range older[:min(len(older), 3)] {
			tree, err := p.in.Facts.Client.Tree(p.ctx, r.pkg.Name, v)
			if err != nil {
				continue
			}
			tree[r.pkg.Name] = append(slices.DeleteFunc(tree[r.pkg.Name], func(x string) bool { return x == v }), version)
			o.tree = tree
			break
		}
		r.options = append(r.options, o)
	}
	slices.SortStableFunc(r.options, func(a, b *option) int { return compare(a.version, b.version) })
}

// allowed reports whether everybody who asks for a package already accepts
// the fixed version, so that only the lock file has to change.
func (p *planner) allowed(x *problem) bool {
	if x.safe == "" {
		return false
	}
	for _, pkg := range x.pkgs {
		n := 0
		for _, d := range p.in.Graph.Direct(pkg) {
			if d.Dep.Group == inventory.Peer {
				continue
			}
			if n++; !fits(x.safe, d.Dep.Range) {
				return false
			}
		}
		for _, up := range p.in.Graph.Parents(pkg) {
			if n++; !fits(x.safe, up.Edge.Range) {
				return false
			}
		}
		if n == 0 {
			return false
		}
	}
	return true
}

// refresh is one step per lock file: write it again with the newest versions
// that the declared ranges allow.
func (p *planner) refresh(list []*problem) {
	for _, l := range p.in.Project.Locks {
		m := p.lockOwner(l)
		if m == nil || m.Ecosystem != inventory.NPM {
			continue
		}
		var names []string
		var fs []*scanner.Finding
		for _, x := range list {
			if slices.ContainsFunc(x.pkgs, func(pkg *inventory.Package) bool { return pkg.Lock == l }) {
				names = append(names, x.f.Package.Name)
				fs = append(fs, x.f)
			}
		}
		if f := p.behind; f != nil && slices.ContainsFunc(f.Packages, func(r scanner.PackageRef) bool {
			return slices.ContainsFunc(p.byID[r.Ecosystem+" "+r.ID()], func(pkg *inventory.Package) bool { return pkg.Lock == l })
		}) {
			fs = append(fs, f)
		}
		if len(fs) == 0 {
			continue
		}
		slices.Sort(names)
		names = slices.Compact(names)
		s := scanner.Step{Action: "refresh", Package: l.Path, Packages: names, Jump: "minor", Manifest: l.Path, Command: rules.UpdateAll(m), Why: i18n.T("newer versions within the ranges you already allow")}
		for _, f := range fs {
			p.add(s, f)
			if f.Fix == nil {
				f.Fix = &scanner.Fix{Autofix: "review", Command: s.Command}
			}
		}
	}
}

// override forces versions where no release of the packages in between asks
// for a fixed one.
func (p *planner) override(list []*problem) {
	list = slices.DeleteFunc(list, func(x *problem) bool {
		if x.safe == "" {
			p.wait(x)
			return true
		}
		// npm refuses to override what the project declares itself.
		i := slices.IndexFunc(x.roots, func(r *root) bool { return r.pkg.Name == x.pkgs[0].Name })
		if i >= 0 {
			p.upgrade(x.roots[i], x, x.safe)
		}
		return i >= 0
	})
	for _, l := range p.in.Project.Locks {
		m := p.lockOwner(l)
		to := map[string]string{}
		var fs []*problem
		for _, x := range list {
			if !slices.ContainsFunc(x.pkgs, func(pkg *inventory.Package) bool { return pkg.Lock == l }) {
				continue
			}
			name := x.pkgs[0].Name
			if to[name] == "" || compare(x.safe, to[name]) > 0 {
				to[name] = x.safe
			}
			fs = append(fs, x)
		}
		if len(fs) == 0 || m == nil {
			continue
		}
		slices.SortStableFunc(fs, func(a, b *problem) int { return cmp.Compare(b.f.Severity, a.f.Severity) })
		var names, lines []string
		for name := range to {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			lines = append(lines, `"`+name+`": "^`+to[name]+`"`)
		}
		s := scanner.Step{Action: "override", Package: shorten(names), Packages: names, Jump: "major", Manifest: m.Path, Command: rules.Override(m, strings.Join(lines, ", ")), Why: i18n.T("the packages in between still ask for the vulnerable version; test well, because they were not made for the new one")}
		for _, x := range fs {
			p.add(s, x.f)
			if x.f.Fix == nil {
				x.f.Fix = &scanner.Fix{Autofix: "review", Command: rules.Override(m, `"`+x.pkgs[0].Name+`": "^`+x.safe+`"`)}
			}
		}
	}
}
