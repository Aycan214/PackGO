package plan

import (
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/registry"
	"github.com/Aycan214/packgo/internal/semver"
)

// unit is a declared npm package, or several of one scope that are released
// together and stand on the same version. A unit moves as a whole.
type unit struct {
	scope   string // the lock file it belongs to
	members []*member
	have    string
	to      string // the same as have while it stays
	choices []string
	asked   bool
}

type member struct {
	manifest *inventory.Manifest
	dep      *inventory.Dependency
	closes   []*problem
}

func (u *unit) moves() bool { return u.to != u.have }

func (u *unit) names() []string {
	var out []string
	for _, m := range u.members {
		if !slices.Contains(out, m.dep.Real) {
			out = append(out, m.dep.Real)
		}
	}
	return out
}

// clash: a member of one unit accepts another package only in versions that
// the plan doesn't leave it in. npm refuses to install that.
type clash struct {
	by, with  *unit
	from, pkg string
	rng       string
}

// units groups the declared packages, and gives those that have to move their
// new version.
func (p *planner) units() []*unit {
	var out []*unit
	index := map[string]*unit{}
	for _, m := range p.in.Project.Manifests {
		if m.Ecosystem != inventory.NPM {
			continue
		}
		scope := m.Path
		if m.Lock != nil {
			scope = m.Lock.Path
		}
		for _, d := range m.Deps {
			if d.Package == nil || d.Group == inventory.Peer || p.leaving[d.Package] != "" {
				continue
			}
			k := scope + "\x00" + family(d.Real) + "\x00" + d.Package.Version
			if index[k] == nil {
				index[k] = &unit{scope: scope, have: d.Package.Version, to: d.Package.Version}
				out = append(out, index[k])
			}
			x := &member{manifest: m, dep: d}
			u := index[k]
			u.members = append(u.members, x)
			for _, mv := range p.moves {
				if mv.dep == d {
					x.closes = mv.closes
					if compare(mv.to, u.to) > 0 {
						u.to = mv.to
					}
				}
			}
		}
	}
	// Not every package of a scope has the same version numbers.
	for i := 0; i < len(out); i++ {
		u := out[i]
		if names := u.names(); !u.moves() || len(names) < 2 || !slices.ContainsFunc(names, func(n string) bool { return !p.released(n, u.to) }) {
			continue
		}
		var parts []*unit
		for _, name := range u.names() {
			part := &unit{scope: u.scope, have: u.have, to: u.have}
			for _, m := range u.members {
				if m.dep.Real != name {
					continue
				}
				part.members = append(part.members, m)
				for _, mv := range p.moves {
					if mv.dep == m.dep && compare(mv.to, part.to) > 0 {
						part.to = mv.to
					}
				}
			}
			parts = append(parts, part)
		}
		out = slices.Replace(out, i, i+1, parts...)
		i += len(parts) - 1
	}
	return out
}

// peers are the versions that a release accepts of the packages it is made to
// work with.
func (p *planner) peers(name, version string) map[string]string {
	if v := p.in.Facts.NPM[name+"@"+version]; v != nil {
		return v.PeerRanges
	}
	p.askPeers([]string{name + "@" + version})
	return p.peerRanges[name+"@"+version]
}

// askPeers asks for the peers of several releases at the same time.
func (p *planner) askPeers(ids []string) {
	ids = slices.DeleteFunc(slices.Clone(ids), func(id string) bool {
		_, known := p.peerRanges[id]
		return known || p.in.Facts.NPM[id] != nil
	})
	slices.Sort(ids)
	ids = slices.Compact(ids)
	got := make([]map[string]string, len(ids))
	_ = httpx.Each(p.ctx, len(ids), func(i int) error {
		at := strings.LastIndexByte(ids[i], '@')
		if v, err := p.in.Facts.Client.NPMVersion(p.ctx, ids[i][:at], ids[i][at+1:]); err == nil {
			got[i] = v.PeerRanges
		}
		return nil
	})
	for i, id := range ids {
		p.peerRanges[id] = got[i]
	}
}

func (p *planner) askReleases(names []string) {
	names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { _, known := p.releases[n]; return known })
	slices.Sort(names)
	names = slices.Compact(names)
	got := make([][]registry.Release, len(names))
	_ = httpx.Each(p.ctx, len(names), func(i int) error {
		got[i], _ = p.in.Facts.Client.Releases(p.ctx, inventory.NPM, names[i])
		return nil
	})
	for i, n := range names {
		p.releases[n] = got[i]
	}
}

// clashes lists what the package manager would refuse. What doesn't fit today
// either is none of the plan's business.
func (p *planner) clashes(units []*unit) []clash {
	var out []clash
	var ids []string
	for _, u := range units {
		for _, name := range u.names() {
			ids = append(ids, name+"@"+u.to)
		}
	}
	p.askPeers(ids)
	for _, u := range units {
		for _, name := range u.names() {
			ranges := p.peers(name, u.to)
			for _, t := range units {
				if t == u || t.scope != u.scope || !u.moves() && !t.moves() {
					continue
				}
				for _, m := range t.members {
					rng := ranges[m.dep.Name]
					if rng == "" {
						continue
					}
					if match, ok := semver.Satisfies(t.to, rng); ok && !match {
						c := clash{u, t, name, m.dep.Name, rng}
						if !slices.Contains(out, c) {
							out = append(out, c)
						}
					}
				}
			}
		}
	}
	return out
}

// options are the versions a unit could go to instead: the newest of each
// major version from where it stands.
func (p *planner) choices(u *unit) []string {
	if u.asked {
		return u.choices
	}
	u.asked = true
	names := u.names()
	if p.private(u) {
		return nil
	}
	p.askReleases(names)
	latest, _ := p.in.Facts.Newest(inventory.NPM, names[0])
	best := map[uint64]string{}
	for _, r := range p.releases[names[0]] {
		v, ok := semver.Parse(r.Version)
		if !ok || facts.Prerelease(inventory.NPM, r.Version) || compare(r.Version, u.to) <= 0 || latest != "" && compare(r.Version, latest) > 0 {
			continue
		}
		if best[uint64(v.Major)] == "" || compare(r.Version, best[uint64(v.Major)]) > 0 {
			best[uint64(v.Major)] = r.Version
		}
	}
	for _, v := range best {
		if !slices.ContainsFunc(names[1:], func(n string) bool { return !p.released(n, v) }) {
			u.choices = append(u.choices, v)
		}
	}
	slices.SortFunc(u.choices, compare)
	return u.choices
}

func (p *planner) private(u *unit) bool {
	return slices.ContainsFunc(u.members, func(m *member) bool { _, private := p.in.Facts.Private[m.dep.Package]; return private })
}

// prepare asks at the same time for all that settle wants to know about the
// units that don't fit together yet.
func (p *planner) prepare(open []clash) {
	var units []*unit
	var names, ids []string
	for _, c := range open {
		for _, u := range []*unit{c.with, c.by} {
			if !u.asked && !slices.Contains(units, u) && !p.private(u) {
				units, names = append(units, u), append(names, u.names()...)
			}
		}
	}
	p.askReleases(names)
	for _, u := range units {
		for _, v := range p.choices(u) {
			for _, name := range u.names() {
				ids = append(ids, name+"@"+v)
			}
		}
	}
	p.askPeers(ids)
}

// settle moves further packages, or moves some further, until the package
// manager accepts all of them side by side. It returns what it could not
// solve.
func (p *planner) settle(units []*unit) []clash {
	open := p.clashes(units)
	seen := map[string]bool{}
	state := func() string {
		var b strings.Builder
		for _, u := range units {
			b.WriteString(u.to + " ")
		}
		return b.String()
	}
	for range 60 {
		if len(open) == 0 {
			return nil
		}
		seen[state()] = true
		p.prepare(open)
		var best *unit
		var bestTo string
		var bestOpen []clash
		for _, c := range open {
			for _, u := range []*unit{c.with, c.by} {
				old := u.to
				for _, v := range p.choices(u) {
					if compare(v, old) <= 0 {
						continue
					}
					u.to = v
					// A step sideways is fine as long as it leads somewhere new.
					if now := p.clashes(units); !seen[state()] && len(now) <= len(open) && (best == nil || len(now) < len(bestOpen)) {
						best, bestTo, bestOpen = u, v, now
					}
				}
				u.to = old
			}
			if best != nil && len(bestOpen) < len(open) {
				break
			}
		}
		if best == nil {
			break
		}
		best.to, open = bestTo, bestOpen
	}
	return open
}

// together groups the moving units that need each other: with only one of
// them in the new version, the package manager would refuse.
func (p *planner) together(units []*unit) [][]*unit {
	group := map[*unit]*unit{}
	var find func(u *unit) *unit
	find = func(u *unit) *unit {
		if group[u] == nil || group[u] == u {
			return u
		}
		return find(group[u])
	}
	refuses := func(name, version, pkg, other string) bool {
		rng := p.peers(name, version)[pkg]
		match, ok := semver.Satisfies(other, rng)
		return rng != "" && ok && !match
	}
	for _, u := range units {
		for _, t := range units {
			if u == t || u.scope != t.scope || !u.moves() || !t.moves() {
				continue
			}
			for _, name := range u.names() {
				for _, m := range t.members {
					if refuses(name, u.to, m.dep.Name, t.have) || refuses(name, u.have, m.dep.Name, t.to) {
						group[find(u)] = find(t)
					}
				}
			}
		}
	}
	var out [][]*unit
	at := map[*unit]int{}
	for _, u := range units {
		if !u.moves() {
			continue
		}
		root := find(u)
		i, ok := at[root]
		if !ok {
			i = len(out)
			at[root] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], u)
	}
	return out
}

func (c clash) text() string {
	return i18n.Tf("%s@%s works only with %s %s.", c.from, c.by.to, c.pkg, c.rng)
}
