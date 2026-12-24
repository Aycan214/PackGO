package rules

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/deps"
	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/reach"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/usage"
)

// Options change what the rules accept.
type Options struct {
	Cooldown time.Duration
	Now      time.Time
	// Keep are packages that must not be called unused.
	Keep         []string
	LicenseAllow []string
	LicenseDeny  []string
	Production   bool // leave out what only development needs
}

// GoVersion is the Go release a module is built with.
type GoVersion struct {
	Version string
	At      scanner.Place
	// Exact: a build really uses it, not only a newer one.
	Exact bool
	Vulns []*advisory.Vuln
}

// Input is everything the rules look at.
type Input struct {
	Project *inventory.Project
	NPM     map[*inventory.Manifest]*usage.Result
	Go      map[*inventory.Manifest]*usage.GoResult
	Reach   map[*inventory.Manifest]*reach.Graph
	// GoVersions by manifest.
	GoVersions map[*inventory.Manifest]GoVersion
	Facts      *facts.Facts
	Graph      *deps.Graph
	// Texts of the project's own license files, for Go.
	OwnLicense string
	Options    Options
}

type run struct {
	*Input
	out  []scanner.Finding
	ship *shipment
}

// Run applies every rule.
func Run(in *Input) []scanner.Finding {
	r := &run{Input: in}
	r.malware()
	r.vulns()
	r.goVersions()
	r.supply()
	r.upkeep()
	r.hygiene()
	r.lockfiles()
	r.licenses()
	return r.out
}

func (r *run) add(f scanner.Finding) *scanner.Finding {
	r.out = append(r.out, f)
	return &r.out[len(r.out)-1]
}

// packages returns one package per name and version, in order. With
// --production only those that get into production.
func (r *run) packages() []*inventory.Package {
	var out []*inventory.Package
	seen := map[facts0]int{}
	for _, pkg := range r.Project.Packages("") {
		if r.skip(pkg) {
			continue
		}
		k := facts0{pkg.Ecosystem, pkg.Name, pkg.Version}
		if i, ok := seen[k]; ok {
			// The copy that matters more stands for all: production before
			// development, known before worked out, declared before brought along.
			if r.better(pkg, out[i]) {
				out[i] = pkg
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, pkg)
	}
	return out
}

type facts0 struct {
	eco           inventory.Ecosystem
	name, version string
}

func (r *run) skip(pkg *inventory.Package) bool {
	return r.Options.Production && r.scope(pkg) == development
}

func (r *run) better(a, b *inventory.Package) bool {
	score := func(p *inventory.Package) int {
		n := 0
		if r.scope(p) != development {
			n += 4
		}
		if !r.guessed(p) {
			n += 2
		}
		if r.Graph.IsDirect(p) {
			n++
		}
		return n
	}
	return score(a) > score(b)
}

const development = "development"

// scope is where a package ends up. A Go module that only tests import is a
// development package too.
func (r *run) scope(pkg *inventory.Package) string {
	if pkg.Ecosystem == inventory.Go {
		if r.onlyInGoTests(pkg) {
			return development
		}
		return "production"
	}
	return deps.Scope(pkg)
}

func (r *run) onlyInGoTests(pkg *inventory.Package) bool {
	ds := r.Graph.Direct(pkg)
	return len(ds) > 0 && !slices.ContainsFunc(ds, func(d deps.Direct) bool {
		g := r.Go[d.Manifest]
		if g == nil || d.Dep.Group == inventory.Indirect {
			return true
		}
		u := g.Uses[d.Dep.Name]
		return u == nil || len(u.Tests) == 0 || len(u.Code)+len(u.Other) > 0
	})
}

// at is where a package stands: its line in a manifest, or in the lock file
// if another package brings it along.
func (r *run) at(pkg *inventory.Package) scanner.Place {
	if ds := r.Graph.Direct(pkg); len(ds) > 0 {
		return scanner.Place{File: ds[0].Manifest.Path, Line: ds[0].Dep.Line}
	}
	if pkg.Lock != nil {
		return scanner.Place{File: pkg.Lock.Path, Line: pkg.Line}
	}
	return scanner.Place{}
}

// others are further manifests that declare the package.
func (r *run) others(pkg *inventory.Package) []scanner.Place {
	var out []scanner.Place
	ds := r.Graph.Direct(pkg)
	for i := 1; i < len(ds); i++ {
		out = append(out, scanner.Place{File: ds[i].Manifest.Path, Line: ds[i].Dep.Line})
	}
	return out
}

// Ref describes a package for a finding.
func (r *run) ref(pkg *inventory.Package) scanner.PackageRef {
	ref := scanner.PackageRef{Ecosystem: string(pkg.Ecosystem), Name: scanner.Clean(pkg.Name), Version: scanner.Clean(pkg.Version), Scope: r.scope(pkg), Direct: r.Graph.IsDirect(pkg), PURL: PURL(pkg.Ecosystem, pkg.Name, pkg.Version)}
	for _, p := range r.Graph.Path(pkg) {
		ref.Path = append(ref.Path, scanner.Clean(p.ID()))
	}
	return ref
}

// PURL is a package's universal address.
func PURL(eco inventory.Ecosystem, name, version string) string {
	kind := "npm"
	if eco == inventory.Go {
		kind = "golang"
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(parts[i]), "@", "%40")
	}
	out := "pkg:" + kind + "/" + strings.Join(parts, "/")
	if version != "" {
		out += "@" + url.PathEscape(version)
	}
	return out
}

// found starts a finding about one package.
func (r *run) found(id string, pkg *inventory.Package, key ...string) scanner.Finding {
	f := scanner.NewFinding(rule(id), r.at(pkg), append([]string{string(pkg.Ecosystem), pkg.Name}, key...)...)
	ref := r.ref(pkg)
	f.Package = &ref
	f.Title += ": " + ref.ID()
	f.Places = r.others(pkg)
	if r.guessed(pkg) {
		f.Confidence = scanner.ConfidenceLikely
	}
	return f
}

// guessed: without a lock file, another version may be installed than the one
// that an install would bring today.
func (r *run) guessed(pkg *inventory.Package) bool {
	return pkg.Lock != nil && pkg.Lock.Stand == inventory.WorkedOut && !slices.ContainsFunc(r.Graph.Direct(pkg), func(d deps.Direct) bool { return d.Dep.Range == pkg.Version })
}

// declared starts a finding about a line of a manifest.
func (r *run) declared(id string, m *inventory.Manifest, d *inventory.Dependency) scanner.Finding {
	f := scanner.NewFinding(rule(id), scanner.Place{File: m.Path, Line: d.Line}, string(m.Ecosystem), d.Real, m.Dir)
	ref := scanner.PackageRef{Ecosystem: string(m.Ecosystem), Name: scanner.Clean(d.Real), Direct: true, Scope: scopeOf(d.Group)}
	if d.Package != nil {
		ref.Version = scanner.Clean(d.Package.Version)
	}
	ref.PURL = PURL(m.Ecosystem, d.Real, ref.Version)
	f.Package = &ref
	f.Title += ": " + scanner.Clean(d.Name)
	return f
}

func scopeOf(g inventory.Group) string {
	switch g {
	case inventory.Dev:
		return development
	case inventory.Optional:
		return "optional"
	}
	return "production"
}

// group makes one finding of several packages of the same rule. fixed
// findings keep their fingerprint when the list changes.
func (r *run) group(id string, at scanner.Place, list []scanner.PackageRef, key ...string) scanner.Finding {
	f := scanner.NewFinding(rule(id), at, key...)
	slices.SortStableFunc(list, func(a, b scanner.PackageRef) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	f.Packages = list
	f.Evidence = names(list, 6)
	return f
}

// names lists the first few packages and counts the rest.
func names(list []scanner.PackageRef, n int) string {
	var out []string
	for i, p := range list {
		if i == n && len(list) > n+1 {
			return i18n.Tf("%s and %d more", strings.Join(out, ", "), len(list)-n)
		}
		s := p.ID()
		if p.Detail != "" {
			s += " (" + p.Detail + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func fixCommand(safe bool, format string, args ...any) *scanner.Fix {
	f := &scanner.Fix{Autofix: "review", Command: fmt.Sprintf(format, args...)}
	if safe {
		f.Autofix = "safe"
	}
	return f
}

// adjust moves the severity by some steps and notes why.
func adjust(f *scanner.Finding, steps int, reason string) {
	if f.Priority == nil {
		f.Priority = &scanner.Priority{Base: f.Severity}
	}
	f.Severity = max(info, min(critical, f.Severity+scanner.Severity(steps)))
	f.Priority.Final = f.Severity
	f.Priority.Reasons = append(f.Priority.Reasons, reason)
}

// Manager is the package manager a manifest uses: npm, yarn, pnpm, bun or go.
func Manager(m *inventory.Manifest) string {
	if m == nil {
		return "npm"
	}
	if m.Ecosystem == inventory.Go {
		return "go"
	}
	if m.Lock != nil && m.Lock.Stand != inventory.WorkedOut {
		switch m.Lock.Kind {
		case "yarn.lock":
			return "yarn"
		case "pnpm-lock.yaml":
			return "pnpm"
		case "bun.lock", "bun.lockb":
			return "bun"
		}
		return "npm"
	}
	for x := m; x != nil; x = x.Parent {
		if x.NPM != nil && x.NPM.PackageManager != "" {
			name, _, _ := strings.Cut(x.NPM.PackageManager, "@")
			return name
		}
	}
	return "npm"
}

func berry(m *inventory.Manifest) bool {
	return m != nil && m.Lock != nil && m.Lock.Kind == "yarn.lock" && strings.HasPrefix(m.Lock.Format, "berry")
}

// matches reports whether a name fits one of the patterns.
func matches(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return scanner.Glob(p, name) })
}
