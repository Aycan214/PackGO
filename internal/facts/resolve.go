package facts

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/lists"
	"github.com/Aycan214/packgo/internal/npm"
	"github.com/Aycan214/packgo/internal/registry"
	"github.com/Aycan214/packgo/internal/semver"
)

// maxWorkedOut limits the packages of a project without a lock file.
const maxWorkedOut = 8000

// WorkOut finds out which versions an install would bring today, for every
// npm project without a lock file, and ties them to its manifests. The same
// goes for what a manifest asks for and its lock file doesn't have. It chooses
// like npm does. Nothing is installed.
func WorkOut(ctx context.Context, h *httpx.Client, p *inventory.Project, patterns []string) error {
	x := newPrivacy(p, patterns)
	type group struct {
		root *inventory.Manifest
		lock *inventory.Lockfile
	}
	groups := map[group][]*inventory.Manifest{}
	var order []group
	for _, m := range p.Manifests {
		if m.Ecosystem != inventory.NPM || m.Problem != "" || m.Lock != nil && (m.Lock.Problem != "" || len(m.Unlocked()) == 0) {
			continue
		}
		g := group{m, m.Lock}
		if m.Parent != nil && (m.Lock == nil || m.Parent.Lock == m.Lock) {
			g.root = m.Parent
		}
		if groups[g] == nil {
			order = append(order, g)
		}
		groups[g] = append(groups[g], m)
	}
	r := &resolver{c: &registry.Client{H: h}, x: x, known: map[string]*registry.NPMPackage{}}
	for _, g := range order {
		if err := r.project(ctx, p, g.root, groups[g]); err != nil {
			return err
		}
	}
	return nil
}

type resolver struct {
	c     *registry.Client
	x     *privacy
	known map[string]*registry.NPMPackage // nil if the registry has none
	// locked is what the lock file of the current project has, by name.
	locked map[string][]*inventory.Package
}

// has returns the newest locked version that a range allows, or nil.
func (r *resolver) has(name, rng string) *inventory.Package {
	var best *inventory.Package
	for _, pkg := range r.locked[name] {
		if fits(pkg.Version, rng) && (best == nil || compare(inventory.NPM, pkg.Version, best.Version) > 0) {
			best = pkg
		}
	}
	return best
}

// want is a package that something asks for.
type want struct {
	name, real, rng string
	peer            bool
	take            func(*inventory.Package)
}

func (r *resolver) project(ctx context.Context, p *inventory.Project, root *inventory.Manifest, members []*inventory.Manifest) error {
	l := &inventory.Lockfile{Path: root.Path, Stand: inventory.WorkedOut, Beside: members[0].Lock, Importers: map[string]map[string]inventory.Resolution{}}
	r.locked = map[string][]*inventory.Package{}
	if l.Beside != nil {
		for _, pkg := range l.Beside.Packages {
			if pkg.Source == inventory.FromRegistry {
				r.locked[pkg.Name] = append(r.locked[pkg.Name], pkg)
			}
		}
	}
	folders := map[string]string{} // of the project's own packages
	for _, m := range p.Manifests {
		if m.Parent != root && m != root {
			continue
		}
		if m.Name != "" {
			folders[m.Name] = m.Dir
		}
	}
	forced := overrides{}
	if root.NPM != nil {
		for _, o := range root.NPM.Overrides {
			rng := o.Range
			if name, ok := strings.CutPrefix(rng, "$"); ok {
				if d := root.Find(name); d != nil {
					rng = d.Range
				}
			}
			forced[o.Name] = rng
		}
	}
	first := map[string]*inventory.Package{} // the one at the top of node_modules
	byID := map[string]*inventory.Package{}

	var level []want
	for _, m := range members {
		imp := map[string]inventory.Resolution{}
		l.Importers[m.Dir] = imp
		if l.Beside == nil {
			for _, d := range m.Deps {
				if dir, own := folders[d.Real]; own {
					imp[d.Name] = inventory.Resolution{Range: d.Range, Version: "link:" + dir}
				}
			}
		}
		for _, d := range m.Unlocked() {
			if _, own := folders[d.Real]; own {
				continue
			}
			level = append(level, want{name: d.Name, real: d.Real, rng: d.Range, take: func(pkg *inventory.Package) {
				imp[d.Name] = inventory.Resolution{Range: d.Range, Package: pkg}
			}})
		}
	}
	if err := r.fetch(ctx, root, forced, level); err != nil {
		return err
	}
	for len(level) > 0 {
		var next []want
		for _, w := range level {
			name, rng := w.real, forced.of(w.real, w.rng)
			if old := first[w.name]; old != nil && old.Name == name && (w.peer || fits(old.Version, rng)) {
				w.take(old)
				continue
			}
			if old := r.has(name, rng); old != nil {
				w.take(old)
				continue
			}
			version := choose(r.known[name], rng)
			if version == "" {
				continue
			}
			pkg := byID[name+"@"+version]
			if pkg == nil {
				if len(l.Packages) == maxWorkedOut {
					return fmt.Errorf("%s asks for more than %d packages", root.Path, maxWorkedOut)
				}
				pkg = made(l, name, version, r.known[name].Versions[version])
				byID[pkg.ID()] = pkg
				l.Packages = append(l.Packages, pkg)
				next = append(next, r.wants(pkg)...)
			}
			if first[w.name] == nil {
				first[w.name] = pkg
			}
			w.take(pkg)
		}
		level = next
	}
	if len(l.Packages) == 0 && l.Beside == nil {
		return nil
	}
	npm.Connect(l, members)
	if l.Beside == nil {
		for _, m := range members {
			m.Lock = l
		}
	}
	p.Locks = append(p.Locks, l)
	return nil
}

// overrides are the ranges that a project forces on a package.
type overrides map[string]string

func (o overrides) of(name, rng string) string {
	if x := o[name]; x != "" && !strings.HasPrefix(x, "npm:") {
		rng = x
	}
	return bare(rng)
}

// fetch asks the registry about every package that an install can bring. It
// follows each answer at once instead of waiting for a whole level, because
// some answers take a hundred times as long as others.
func (r *resolver) fetch(ctx context.Context, root *inventory.Manifest, forced overrides, level []want) error {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		asked   int
		seen    = map[[2]string]bool{}
		waiting = map[string][]string{} // ranges, by the name whose answer is on its way
		need    func(name, rng string)
	)
	follow := func(p *registry.NPMPackage, name, rng string) {
		version := choose(p, rng)
		if version == "" || seen[[2]string{name, "=" + version}] {
			return
		}
		seen[[2]string{name, "=" + version}] = true
		c := p.Versions[version]
		for _, list := range []map[string]string{c.Deps, c.Optional, c.Peers} {
			for n, rng := range list {
				if real, src := npm.Classify(n, rng); src == inventory.FromRegistry {
					need(real, forced.of(real, rng))
				}
			}
		}
	}
	need = func(name, rng string) {
		if seen[[2]string{name, rng}] {
			return
		}
		seen[[2]string{name, rng}] = true
		if r.has(name, rng) != nil {
			return
		}
		if p, ok := r.known[name]; ok {
			follow(p, name, rng)
			return
		}
		waiting[name] = append(waiting[name], rng)
		if len(waiting[name]) > 1 {
			return
		}
		if r.x.why(inventory.NPM, name, false, root.Settings) != "" {
			r.known[name] = nil
			return
		}
		if asked++; asked > maxWorkedOut {
			stop(fmt.Errorf("%s asks for more than %d packages", root.Path, maxWorkedOut))
			return
		}
		wg.Go(func() {
			p, err := r.c.NPMPackage(ctx, name)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && !errors.Is(err, httpx.ErrNotFound) {
				stop(err)
				return
			}
			r.known[name] = p
			for _, rng := range waiting[name] {
				follow(p, name, rng)
			}
		})
	}
	mu.Lock()
	for _, w := range level {
		need(w.real, forced.of(w.real, w.rng))
	}
	mu.Unlock()
	wg.Wait()
	return context.Cause(ctx)
}

func made(l *inventory.Lockfile, name, version string, c *registry.NPMChoice) *inventory.Package {
	pkg := &inventory.Package{Ecosystem: inventory.NPM, Name: name, Version: version, Source: inventory.FromRegistry, Lock: l,
		Resolved:  "https://registry.npmjs.org/" + name + "/-/" + path.Base(name) + "-" + version + ".tgz",
		Integrity: c.Integrity, Deprecated: c.Deprecated, Bin: c.Bin, OptionalPeers: c.OptionalPeers, Scripts: inventory.No,
		Peers: slices.Sorted(maps.Keys(c.Peers))}
	if c.Scripts {
		pkg.Scripts = inventory.Yes
	}
	return pkg
}

// wants lists what a package asks for: its dependencies first, then the peers
// that npm adds if the project has none.
func (r *resolver) wants(pkg *inventory.Package) []want {
	c := r.known[pkg.Name].Versions[pkg.Version]
	var out []want
	add := func(list map[string]string, optional, peer bool) {
		for _, name := range slices.Sorted(maps.Keys(list)) {
			real, src := npm.Classify(name, list[name])
			if src != inventory.FromRegistry {
				continue
			}
			out = append(out, want{name: name, real: real, rng: list[name], peer: peer, take: func(to *inventory.Package) {
				pkg.Edges = append(pkg.Edges, inventory.Edge{Name: name, Range: list[name], Optional: optional, To: to})
			}})
		}
	}
	add(c.Deps, false, false)
	add(c.Optional, true, false)
	add(c.Peers, false, true)
	return out
}

// bare takes the range out of an alias, "npm:name@^1".
func bare(rng string) string {
	rest, ok := strings.CutPrefix(rng, "npm:")
	if !ok {
		return rng
	}
	if i := strings.LastIndexByte(rest, '@'); i > 0 {
		return rest[i+1:]
	}
	if lists.Rank(rest) > 0 || strings.HasPrefix(rest, "@") {
		return ""
	}
	return rest
}

func fits(version, rng string) bool {
	match, ok := semver.Satisfies(version, rng)
	return ok && match
}

// choose picks a version like npm does: the one tagged "latest" if the range
// allows it, else the highest, and a deprecated one only if there is no other.
func choose(p *registry.NPMPackage, rng string) string {
	if p == nil {
		return ""
	}
	if v := p.Tags[strings.TrimSpace(rng)]; v != "" && p.Versions[v] != nil {
		return v
	}
	r, ok := semver.ParseRange(rng)
	if !ok {
		return ""
	}
	latest := p.Tags["latest"]
	if v, ok := semver.Parse(latest); ok && p.Versions[latest] != nil && p.Versions[latest].Deprecated == "" && r.Match(v) {
		return latest
	}
	var good, all []string
	for v, c := range p.Versions {
		all = append(all, v)
		if c.Deprecated == "" {
			good = append(good, v)
		}
	}
	if v := r.Max(good); v != "" {
		return v
	}
	return r.Max(all)
}
