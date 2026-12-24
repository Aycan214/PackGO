package rules

import (
	"slices"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/lists"
	"github.com/Aycan214/packgo/internal/usage"
)

// shipment says for the npm packages that the lock file counts as production
// why they are not part of the running program after all. A package that some
// way leads to is in none of the lists.
type shipment struct {
	// unused: only a package that no code imports brings it along.
	unused map[*inventory.Package]*inventory.Package
	// server: only code that a browser or phone app leaves out needs it. The
	// value is the package whose version for browsers does so.
	server map[*inventory.Package]*inventory.Package
	// tools: only build tools and development servers bring it along.
	tools map[*inventory.Package]bool
}

// ships follows every way from the declared packages. The result is kept.
func (r *run) ships() *shipment {
	if r.ship != nil {
		return r.ship
	}
	s := &shipment{unused: map[*inventory.Package]*inventory.Package{}, server: map[*inventory.Package]*inventory.Package{}, tools: map[*inventory.Package]bool{}}
	r.ship = s
	var used, unused, whole, browser []*inventory.Package
	for _, m := range r.Project.Manifests {
		u := r.NPM[m]
		app := browserApp(m)
		for _, d := range m.Deps {
			if d.Package == nil || d.Package.Ecosystem != inventory.NPM || d.Group == inventory.Dev {
				continue
			}
			var use *usage.Use
			if u != nil {
				use = u.Uses[d.Name]
			}
			switch {
			case use != nil && use.Verdict == usage.Unused:
				unused = append(unused, d.Package)
				continue
			case lists.BuildTool(d.Real) && use != nil && len(use.Code) == 0:
				used = append(used, d.Package)
				continue
			}
			used = append(used, d.Package)
			if app {
				browser = append(browser, d.Package)
			} else {
				whole = append(whole, d.Package)
			}
		}
	}
	every := func(_, _ *inventory.Package) bool { return true }
	program := func(_, to *inventory.Package) bool { return !lists.Workshop(to.Name) }
	reached := walk(used, every)
	// What the program contains if a browser app leaves nothing out, and what
	// it really contains.
	full := walk(slices.Concat(whole, browser), program)
	inApp := walk(whole, program)
	left := map[*inventory.Package]*inventory.Package{}
	for pkg := range walk(browser, func(from, to *inventory.Package) bool {
		if lists.ServerOnly(from.Name, to.Name) {
			if left[to] == nil || inventory.ComparePackages(from, left[to]) < 0 {
				left[to] = from
			}
			return false
		}
		return program(from, to)
	}) {
		inApp[pkg] = true
	}
	for _, d := range unused {
		for pkg := range walk([]*inventory.Package{d}, every) {
			if !reached[pkg] && pkg != d && (s.unused[pkg] == nil || inventory.ComparePackages(d, s.unused[pkg]) < 0) {
				s.unused[pkg] = d
			}
		}
	}
	for pkg := range reached {
		if !full[pkg] {
			s.tools[pkg] = true
		}
	}
	for _, to := range sorted(left) {
		for pkg := range walk([]*inventory.Package{to}, program) {
			if !inApp[pkg] && s.server[pkg] == nil {
				s.server[pkg] = left[to]
			}
		}
	}
	return s
}

func sorted(m map[*inventory.Package]*inventory.Package) []*inventory.Package {
	var out []*inventory.Package
	for p := range m {
		out = append(out, p)
	}
	slices.SortFunc(out, inventory.ComparePackages)
	return out
}

// walk returns every package that follow leads to.
func walk(from []*inventory.Package, follow func(from, to *inventory.Package) bool) map[*inventory.Package]bool {
	seen := map[*inventory.Package]bool{}
	queue := slices.Clone(from)
	for len(queue) > 0 {
		p := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if seen[p] {
			continue
		}
		seen[p] = true
		for _, e := range p.Edges {
			if e.To != nil && !seen[e.To] && follow(p, e.To) {
				queue = append(queue, e.To)
			}
		}
	}
	return seen
}

// clientBundlers pack an app for browsers or phones; servers means that some
// of the code runs outside of them, where a package is complete.
var (
	clientBundlers = []string{"vite", "react-scripts", "parcel", "parcel-bundler", "@angular/cli", "@angular/build", "@vue/cli-service", "expo", "react-native", "@ionic/angular", "@quasar/app-vite", "quasar"}
	servers        = []string{"express", "fastify", "koa", "@hapi/hapi", "hono", "@hono/node-server", "@nestjs/core", "polka", "restify", "h3", "nitropack", "next", "nuxt", "nuxt3", "gatsby", "astro", "@sveltejs/kit", "@remix-run/node", "@remix-run/serve", "@react-router/node", "@react-router/serve", "@solidjs/start", "@tanstack/react-start", "vike", "vite-plugin-ssr", "@angular/ssr", "@nguniversal/express-engine", "electron", "nw"}
)

// browserApp reports whether everything a package.json builds runs in a
// browser or on a phone.
func browserApp(m *inventory.Manifest) bool {
	if m.NPM == nil || m.NPM.PublishesCode || startsWithNode(m) {
		return false
	}
	has := func(names []string) bool {
		return slices.ContainsFunc(m.Deps, func(d *inventory.Dependency) bool { return slices.Contains(names, d.Name) })
	}
	return has(clientBundlers) && !has(servers)
}

// buildOnly: the package is declared for production, but only tools such as
// react-scripts, which the code itself never imports, bring it along.
func (r *run) buildOnly(pkg *inventory.Package) bool { return r.ships().tools[pkg] }
