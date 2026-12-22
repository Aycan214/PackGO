package plan

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/registry"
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
			p.wait(x, i18n.T("no fixed version yet"), i18n.T("no fixed versions yet"))
		default:
			gomods = append(gomods, x)
		}
	}
	p.goModules(gomods)
	p.npmPackages(npm)
}

// blocked says why nothing can be done about a vulnerability now. Those with
// the same reason become one step.
type blocked struct {
	x         *problem
	why, many string
}

func (p *planner) wait(x *problem, why, many string) {
	p.waiting = append(p.waiting, blocked{x, why, many})
}

func (p *planner) waits() {
	groups := map[string][]blocked{}
	var order []string
	for _, b := range p.waiting {
		k := b.x.f.URL + "\x00" + b.many
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], b)
	}
	for _, k := range order {
		g := groups[k]
		x := g[0].x
		s := scanner.Step{Action: "wait", Package: x.f.Package.Name, From: x.f.Package.Version, Manifest: x.f.URL, Why: g[0].why}
		if len(g) > 1 {
			var names []string
			for _, b := range g {
				if !slices.Contains(names, b.x.f.Package.Name) {
					names = append(names, b.x.f.Package.Name)
				}
			}
			slices.Sort(names)
			s.Package, s.Packages, s.From, s.Why = shorten(names), names, "", g[0].many
		}
		for _, b := range g {
			p.add(s, b.x.f)
		}
	}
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
	p.upgrades()
}

// move is a declared package that has to change its version.
type move struct {
	manifest *inventory.Manifest
	dep      *inventory.Dependency
	to       string
	closes   []*problem
}

// upgrade remembers that a root has to move, in every manifest that declares
// it.
func (p *planner) upgrade(r *root, x *problem, to string) {
	for _, d := range p.in.Graph.Direct(r.pkg) {
		if d.Dep.Group == inventory.Peer {
			continue
		}
		i := slices.IndexFunc(p.moves, func(m *move) bool { return m.manifest == d.Manifest && m.dep == d.Dep })
		if i < 0 {
			i = len(p.moves)
			p.moves = append(p.moves, &move{manifest: d.Manifest, dep: d.Dep, to: to})
		}
		m := p.moves[i]
		if compare(to, m.to) > 0 {
			m.to = to
		}
		if !slices.Contains(m.closes, x) {
			m.closes = append(m.closes, x)
		}
	}
}

// family is what packages have in common that are released together, such as
// @docusaurus/core and @docusaurus/theme-classic, or nx and @nx/js.
func family(name string) string {
	if scope, _, ok := strings.Cut(strings.TrimPrefix(name, "@"), "/"); ok {
		return scope
	}
	return name
}

// upgrades turns the moves into steps. Packages that only accept each other in
// their new versions share one.
func (p *planner) upgrades() {
	if len(p.moves) == 0 {
		return
	}
	units := p.units()
	open := p.settle(units)
	for _, group := range p.together(units) {
		note := ""
		if i := slices.IndexFunc(open, func(c clash) bool { return slices.Contains(group, c.by) || slices.Contains(group, c.with) }); i >= 0 {
			note = open[i].text()
		}
		p.upgradeStep(group, note)
	}
}

func (p *planner) released(name, version string) bool {
	p.askReleases([]string{name})
	return slices.ContainsFunc(p.releases[name], func(r registry.Release) bool { return r.Version == version })
}

func (p *planner) upgradeStep(units []*unit, note string) {
	var names, commands []string
	byManifest := map[*inventory.Manifest][]rules.Target{}
	var first *member
	var closes []*problem
	jump, pulled := "", false
	for _, u := range units {
		if j := rules.Jump(inventory.NPM, u.have, u.to); jumpSize(j) > jumpSize(jump) {
			jump = j
		}
		wanted := false
		for _, m := range u.members {
			if !slices.Contains(names, m.dep.Name) {
				names = append(names, m.dep.Name)
			}
			byManifest[m.manifest] = append(byManifest[m.manifest], rules.Target{Dep: m.dep, Version: u.to})
			if len(m.closes) > 0 {
				wanted = true
				if first == nil {
					first = m
				}
			}
			for _, x := range m.closes {
				if !slices.Contains(closes, x) {
					closes = append(closes, x)
				}
			}
		}
		pulled = pulled || !wanted
	}
	if first == nil {
		return
	}
	for _, m := range p.in.Project.Manifests {
		if list := byManifest[m]; len(list) > 0 {
			commands = append(commands, rules.Upgrades(m, list)...)
		}
	}
	npm := rules.Manager(first.manifest) == "npm"
	if npm && len(units) > 1 {
		// npm compares the new versions with old ones deep in the lock file and
		// refuses even what fits. So the first command skips that comparison and
		// the last one makes it, with only the new versions left.
		for i := range commands {
			commands[i] += " --legacy-peer-deps"
		}
		commands = append(commands, rules.Relock(p.rootOf(first.manifest)))
	}
	slices.Sort(names)
	s := scanner.Step{Action: "upgrade", Package: shorten(names), Jump: jump, Manifest: first.manifest.Path, Command: strings.Join(commands, "\n")}
	if len(units) == 1 {
		s.From, s.To = units[0].have, units[0].to
	}
	if len(names) > 1 {
		s.Packages = names
	}
	var own *problem // its own worst problem is the best reason
	for _, u := range units {
		for _, m := range u.members {
			for _, x := range m.closes {
				if x.pkgs[0].Name == m.dep.Real && (own == nil || x.f.Severity > own.f.Severity) {
					own = x
				}
			}
		}
	}
	switch {
	case own == nil:
		s.Why = i18n.T("it brings vulnerable packages along that the new version doesn't need")
	case own.f.RuleID == "upkeep.deprecated":
		s.Why = i18n.T("the author gave this version up")
	default:
		s.Why = own.f.Evidence
	}
	switch {
	case note != "" && npm:
		s.Note = i18n.Tf("npm will refuse this for now: %s", note)
	case note != "":
		s.Note = i18n.Tf("Not everything fits together yet: %s", note)
	case len(units) > 1 && pulled:
		s.Note = i18n.T("They accept each other only in these versions, so some move along although nothing is wrong with them.")
	case len(units) > 1:
		s.Note = i18n.T("They accept each other only in these versions, so they have to move in one go.")
	}
	for _, x := range closes {
		p.add(s, x.f)
		if x.f.Fix == nil {
			x.f.Fix = &scanner.Fix{Autofix: "review", Command: s.Command}
		}
	}
}

func (p *planner) rootOf(m *inventory.Manifest) *inventory.Manifest {
	for m.Parent != nil {
		m = m.Parent
	}
	return m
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
	var wg sync.WaitGroup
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
		r.options = append(r.options, o)
		wg.Go(func() {
			for _, v := range older[:min(len(older), 3)] {
				tree, err := p.in.Facts.Client.Tree(p.ctx, r.pkg.Name, v)
				if err != nil {
					continue
				}
				tree[r.pkg.Name] = append(slices.DeleteFunc(tree[r.pkg.Name], func(x string) bool { return x == v }), version)
				o.tree = tree
				break
			}
		})
	}
	wg.Wait()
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
		if p.behind != nil && p.updates(l) {
			fs = append(fs, p.behind)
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

// updates reports whether a lock file holds packages that lag behind, and the
// declared ranges let all of them go to their newest version.
func (p *planner) updates(l *inventory.Lockfile) bool {
	found := false
	for _, r := range p.behind.Packages {
		latest, _ := p.in.Facts.Newest(inventory.NPM, r.Name)
		for _, pkg := range p.byID[r.Ecosystem+" "+r.ID()] {
			if pkg.Lock != l {
				continue
			}
			found = true
			for _, d := range p.in.Graph.Direct(pkg) {
				if d.Dep.Group != inventory.Peer && !fits(latest, d.Dep.Range) {
					return false
				}
			}
		}
	}
	return found
}

// override forces versions where no release of the packages in between asks
// for a fixed one. That only works within a major version: a package that was
// made for glob 10 breaks with glob 14.
func (p *planner) override(list []*problem) {
	list = slices.DeleteFunc(list, func(x *problem) bool {
		if x.safe == "" {
			p.wait(x, i18n.T("no fixed version yet"), i18n.T("no fixed versions yet"))
			return true
		}
		// npm refuses to override what the project declares itself.
		if i := slices.IndexFunc(x.roots, func(r *root) bool { return r.pkg.Name == x.pkgs[0].Name }); i >= 0 {
			p.upgrade(x.roots[i], x, x.safe)
			return true
		}
		if rules.Jump(inventory.NPM, x.pkgs[0].Version, x.safe) == "major" {
			p.wait(x, i18n.Tf("only %s fixes it, a new major version that the packages in between don't accept yet", x.safe), i18n.T("only new major versions fix them, and the packages in between don't accept those yet"))
			return true
		}
		return false
	})
	for _, l := range p.in.Project.Locks {
		m := p.lockOwner(l)
		entries := map[string]string{} // selector to version
		var names []string
		var fs []*problem
		for _, x := range list {
			if m == nil || !slices.ContainsFunc(x.pkgs, func(pkg *inventory.Package) bool { return pkg.Lock == l }) {
				continue
			}
			keys := p.selectors(m, l, x)
			if len(keys) == 0 {
				p.wait(x, i18n.Tf("only %s fixes it, and %s can't force it for a single package", x.safe, rules.Manager(m)), i18n.Tf("%s can't force the fixed versions for single packages", rules.Manager(m)))
				continue
			}
			for _, k := range keys {
				if entries[k] == "" || compare(x.safe, entries[k]) > 0 {
					entries[k] = x.safe
				}
			}
			names = append(names, x.pkgs[0].Name)
			fs = append(fs, x)
		}
		if len(fs) == 0 {
			continue
		}
		slices.Sort(names)
		names = slices.Compact(names)
		var lines []string
		for _, k := range slices.Sorted(maps.Keys(entries)) {
			lines = append(lines, `"`+k+`": "^`+entries[k]+`"`)
		}
		s := scanner.Step{Action: "override", Package: shorten(names), Packages: names, Jump: "minor", Manifest: m.Path, Command: rules.Override(m, strings.Join(lines, ", ")), Why: i18n.T("the packages in between ask for exactly the vulnerable version, so the fixed one has to be forced")}
		for _, x := range fs {
			p.add(s, x.f)
			if x.f.Fix == nil {
				x.f.Fix = &scanner.Fix{Autofix: "review", Command: s.Command}
			}
		}
	}
}

// selectors are the keys that force a version only where the vulnerable one
// is used. With another major version of the package in the project, its plain
// name would change that one too.
func (p *planner) selectors(m *inventory.Manifest, l *inventory.Lockfile, x *problem) []string {
	name := x.pkgs[0].Name
	single := true
	for _, pkg := range l.Packages {
		if pkg.Name == name && !fits(x.safe, "^"+pkg.Version) && rules.Jump(inventory.NPM, x.safe, pkg.Version) != "minor" && rules.Jump(inventory.NPM, x.safe, pkg.Version) != "patch" && pkg.Version != x.safe {
			single = false
		}
	}
	if single {
		return []string{name}
	}
	v, _ := semver.Parse(x.pkgs[0].Version)
	switch rules.Manager(m) {
	case "npm", "pnpm":
		if v.Major == 0 {
			return []string{name + "@0." + strconv.FormatUint(v.Minor, 10)}
		}
		return []string{name + "@" + strconv.FormatUint(v.Major, 10)}
	case "yarn":
		var out []string
		for _, pkg := range x.pkgs {
			for _, up := range p.in.Graph.Parents(pkg) {
				k := up.Package.Name + "/" + name // Yarn 1: under this parent
				if strings.HasPrefix(l.Format, "berry") {
					k = name + "@npm:" + strings.TrimPrefix(up.Edge.Range, "npm:")
				}
				if pkg.Lock == l && !slices.Contains(out, k) {
					out = append(out, k)
				}
			}
		}
		return out
	}
	return nil
}
