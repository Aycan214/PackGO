package facts

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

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
// npm project without a lock file, and ties them to its manifests. It chooses
// like npm does. Nothing is installed.
func WorkOut(ctx context.Context, h *httpx.Client, p *inventory.Project, patterns []string) error {
	x := newPrivacy(p, patterns)
	groups := map[*inventory.Manifest][]*inventory.Manifest{}
	var order []*inventory.Manifest
	for _, m := range p.Manifests {
		if m.Ecosystem != inventory.NPM || m.Lock != nil || m.Problem != "" {
			continue
		}
		root := m
		if m.Parent != nil {
			root = m.Parent
		}
		if groups[root] == nil {
			order = append(order, root)
		}
		groups[root] = append(groups[root], m)
	}
	r := &resolver{c: &registry.Client{H: h}, x: x, known: map[string]*registry.NPMPackage{}}
	for _, root := range order {
		if err := r.project(ctx, p, root, groups[root]); err != nil {
			return err
		}
	}
	return nil
}

type resolver struct {
	c     *registry.Client
	x     *privacy
	known map[string]*registry.NPMPackage // nil if the registry has none
}

// want is a package that something asks for.
type want struct {
	name, real, rng string
	peer            bool
	take            func(*inventory.Package)
}

func (r *resolver) project(ctx context.Context, p *inventory.Project, root *inventory.Manifest, members []*inventory.Manifest) error {
	l := &inventory.Lockfile{Path: root.Path, Stand: inventory.WorkedOut, Importers: map[string]map[string]inventory.Resolution{}}
	folders := map[string]string{} // of the project's own packages
	for _, m := range members {
		if m.Name != "" {
			folders[m.Name] = m.Dir
		}
	}
	forced := map[string]string{}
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
		for _, d := range m.Deps {
			if dir, own := folders[d.Real]; own {
				imp[d.Name] = inventory.Resolution{Range: d.Range, Version: "link:" + dir}
				continue
			}
			if d.Source != inventory.FromRegistry || d.Group == inventory.Peer && len(d.Also) == 0 {
				continue
			}
			level = append(level, want{name: d.Name, real: d.Real, rng: d.Range, take: func(pkg *inventory.Package) {
				imp[d.Name] = inventory.Resolution{Range: d.Range, Package: pkg}
			}})
		}
	}
	for len(level) > 0 {
		var ask []string
		for _, w := range level {
			if _, ok := r.known[w.real]; !ok {
				r.known[w.real] = nil
				if r.x.why(inventory.NPM, w.real, false, root.Settings) == "" {
					ask = append(ask, w.real)
				}
			}
		}
		got := make([]*registry.NPMPackage, len(ask))
		err := httpx.Each(ctx, len(ask), func(i int) error {
			var err error
			if got[i], err = r.c.NPMPackage(ctx, ask[i]); errors.Is(err, httpx.ErrNotFound) {
				return nil
			}
			return err
		})
		if err != nil {
			return err
		}
		for i, name := range ask {
			r.known[name] = got[i]
		}
		var next []want
		for _, w := range level {
			name, rng := w.real, w.rng
			if o := forced[name]; o != "" && !strings.HasPrefix(o, "npm:") {
				rng = o
			}
			rng = bare(rng)
			if old := first[w.name]; old != nil && old.Name == name && (w.peer || fits(old.Version, rng)) {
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
	if len(l.Packages) == 0 {
		return nil
	}
	npm.Connect(l, members)
	for _, m := range members {
		m.Lock = l
	}
	p.Locks = append(p.Locks, l)
	return nil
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
