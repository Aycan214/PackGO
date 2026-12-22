// Package deps answers questions about who brings a package into a project.
package deps

import (
	"slices"

	"github.com/Aycan214/packgo/internal/inventory"
)

// Direct is a declaration of a package in a manifest.
type Direct struct {
	Manifest *inventory.Manifest
	Dep      *inventory.Dependency
}

// Parent is a package that depends on another one.
type Parent struct {
	Package *inventory.Package
	Edge    inventory.Edge
}

// Graph knows who asks for every package.
type Graph struct {
	parents map[*inventory.Package][]Parent
	direct  map[*inventory.Package][]Direct
	depth   map[*inventory.Package]int
}

// New builds the graph of a project.
func New(p *inventory.Project) *Graph {
	g := &Graph{parents: map[*inventory.Package][]Parent{}, direct: map[*inventory.Package][]Direct{}, depth: map[*inventory.Package]int{}}
	var queue []*inventory.Package
	for _, m := range p.Manifests {
		for _, d := range m.Deps {
			if d.Package == nil {
				continue
			}
			if g.direct[d.Package] == nil {
				queue = append(queue, d.Package)
				g.depth[d.Package] = 1
			}
			g.direct[d.Package] = append(g.direct[d.Package], Direct{m, d})
		}
	}
	for _, l := range p.Locks {
		for _, pkg := range l.Packages {
			for _, e := range pkg.Edges {
				if e.To != nil && e.To != pkg {
					g.parents[e.To] = append(g.parents[e.To], Parent{pkg, e})
				}
			}
		}
	}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		for _, e := range pkg.Edges {
			if e.To != nil && g.depth[e.To] == 0 {
				g.depth[e.To] = g.depth[pkg] + 1
				queue = append(queue, e.To)
			}
		}
	}
	return g
}

// Direct returns where a package is declared, production first.
func (g *Graph) Direct(pkg *inventory.Package) []Direct {
	out := slices.Clone(g.direct[pkg])
	slices.SortStableFunc(out, func(a, b Direct) int { return groupOrder(a.Dep.Group) - groupOrder(b.Dep.Group) })
	return out
}

func groupOrder(g inventory.Group) int {
	return slices.Index([]inventory.Group{inventory.Prod, inventory.Tool, inventory.Optional, inventory.Peer, inventory.Dev, inventory.Indirect}, g)
}

// IsDirect reports whether a manifest names the package itself. In a go.mod
// "// indirect" doesn't count.
func (g *Graph) IsDirect(pkg *inventory.Package) bool {
	return slices.ContainsFunc(g.direct[pkg], func(d Direct) bool { return d.Dep.Group != inventory.Indirect })
}

// Parents returns the packages that depend on a package.
func (g *Graph) Parents(pkg *inventory.Package) []Parent { return g.parents[pkg] }

// Path is the shortest chain from a declared package to this one, itself
// included. It is just the package if nothing is known about the chain.
func (g *Graph) Path(pkg *inventory.Package) []*inventory.Package {
	out := []*inventory.Package{pkg}
	for g.depth[pkg] > 1 {
		var up *inventory.Package
		for _, p := range g.parents[pkg] {
			if d := g.depth[p.Package]; d == g.depth[pkg]-1 && (up == nil || inventory.ComparePackages(p.Package, up) < 0) {
				up = p.Package
			}
		}
		if up == nil {
			break
		}
		out = append(out, up)
		pkg = up
	}
	slices.Reverse(out)
	return out
}

// Roots returns the declared packages that bring this one along.
func (g *Graph) Roots(pkg *inventory.Package) []*inventory.Package {
	seen := map[*inventory.Package]bool{pkg: true}
	queue := []*inventory.Package{pkg}
	var out []*inventory.Package
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if len(g.direct[p]) > 0 {
			out = append(out, p)
		}
		for _, up := range g.parents[p] {
			if !seen[up.Package] {
				seen[up.Package] = true
				queue = append(queue, up.Package)
			}
		}
	}
	slices.SortFunc(out, inventory.ComparePackages)
	return out
}

// Chain is the shortest way from a declared package to another one.
func (g *Graph) Chain(from, to *inventory.Package) []*inventory.Package {
	next := map[*inventory.Package]*inventory.Package{to: nil}
	queue := []*inventory.Package{to}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if p == from {
			var out []*inventory.Package
			for ; p != nil; p = next[p] {
				out = append(out, p)
			}
			return out
		}
		for _, up := range g.parents[p] {
			if _, seen := next[up.Package]; !seen {
				next[up.Package] = p
				queue = append(queue, up.Package)
			}
		}
	}
	return nil
}

// Brings returns the packages that would leave with these packages: what they
// bring along and nothing else needs. The packages themselves are included
// unless something else depends on them.
func (g *Graph) Brings(p *inventory.Project, remove map[*inventory.Dependency]bool) []*inventory.Package {
	keep := map[*inventory.Package]bool{}
	var queue []*inventory.Package
	add := func(pkg *inventory.Package) {
		if pkg != nil && !keep[pkg] {
			keep[pkg] = true
			queue = append(queue, pkg)
		}
	}
	for _, m := range p.Manifests {
		for _, d := range m.Deps {
			if !remove[d] {
				add(d.Package)
			}
		}
	}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		for _, e := range pkg.Edges {
			add(e.To)
		}
	}
	gone := map[*inventory.Package]bool{}
	var out []*inventory.Package
	for d := range remove {
		if d.Package != nil {
			queue = append(queue, d.Package)
		}
	}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if keep[pkg] || gone[pkg] {
			continue
		}
		gone[pkg] = true
		out = append(out, pkg)
		for _, e := range pkg.Edges {
			if e.To != nil {
				queue = append(queue, e.To)
			}
		}
	}
	slices.SortFunc(out, inventory.ComparePackages)
	return out
}

// Scope is "production", "development" or "optional".
func Scope(pkg *inventory.Package) string {
	switch {
	case pkg.Dev:
		return "development"
	case pkg.OptionalOnly:
		return "optional"
	}
	return "production"
}
