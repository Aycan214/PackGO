// Package facts collects what the public services know about a project's
// packages. It decides which names may be asked for at all.
package facts

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	gosemver "golang.org/x/mod/semver"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/deps"
	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/lists"
	"github.com/Aycan214/packgo/internal/npm"
	"github.com/Aycan214/packgo/internal/registry"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
)

// Options of a collection.
type Options struct {
	// Private are name patterns that must not be sent anywhere.
	Private []string
	Now     time.Time
	Offline bool
	// Wants reports whether a rule runs, nil for all of them. What only
	// others need is not asked for.
	Wants func(rule string) bool
	// GoVersions are releases of Go whose vulnerabilities will be wanted, see
	// Facts.GoVersion.
	GoVersions []string
	// Newest has versions that are known to be the newest of npm packages.
	Newest map[string]string
	// Ready is called once NPM and Gone are complete, and with Few also Vulns.
	// The rest may still be on its way.
	Ready func(*Facts)
}

func (o *Options) wants(rules ...string) bool {
	return o.Wants == nil || slices.ContainsFunc(rules, o.Wants)
}

// Facts is everything the services said.
type Facts struct {
	// Private packages were not asked for. The value says why.
	Private map[*inventory.Package]string
	// PrivateNames are declared packages without a locked version.
	PrivateNames map[string]string
	// NPM holds the registry's data by "name@version".
	NPM map[string]*registry.NPMVersion
	// Few says that only rules run that need little from the registry, so NPM
	// lacks most versions. Details gets them.
	Few bool
	// Gone are npm versions the registry no longer has; the value is true if
	// it has no package of that name at all.
	Gone map[string]bool
	// Latest is the newest npm version by name. Of its data, only Version,
	// Deprecated and Repo are always there.
	Latest map[string]*registry.NPMVersion
	// Unknown are declared npm names the registry doesn't have.
	Unknown map[string]bool
	Infos   map[registry.Key]registry.Info
	Go      map[string]*registry.GoModule
	Major   map[string]GoMajor
	Repos   map[string]registry.Repo
	Vulns   map[advisory.Query][]*advisory.Vuln
	// Safe is the nearest version without known vulnerabilities, by the
	// vulnerable one.
	Safe map[advisory.Query]string
	// Before are the releases that came before a version without provenance.
	Before map[string][]*registry.NPMVersion
	// Weekly downloads of names that look like a popular one, and that one.
	Similar map[string]Lookalike
	// Errors holds the first failure by purpose, see the constants.
	Errors map[Purpose]error

	Client *registry.Client
	adv    *advisory.Client
	goes   map[string][]*advisory.Vuln // by release of Go
	newer  map[string]string           // see Current
	mu     sync.Mutex
}

// GoMajor is a newer major version of a module.
type GoMajor struct{ Path, Version string }

// Lookalike is a popular package with nearly the same name.
type Lookalike struct {
	Name       string
	Own, Other int // weekly downloads
}

// Purpose is what a question was asked for.
type Purpose string

const (
	Vulns    Purpose = "vulns"
	Attacks  Purpose = "attacks"  // which vulnerabilities attackers use
	Versions Purpose = "versions" // the npm registry's data about versions
	Newest   Purpose = "newest"
	Dates    Purpose = "dates"  // dates, licenses and repositories
	Advice   Purpose = "advice" // what makes a suggestion better, but no finding
)

func (f *Facts) fail(p Purpose, err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if old := f.Errors[p]; old == nil || errors.Is(old, httpx.ErrOffline) {
		f.Errors[p] = err
	}
}

// Query is the advisory question for a package.
func Query(pkg *inventory.Package) advisory.Query {
	return advisory.Query{Eco: pkg.Ecosystem, Name: pkg.Name, Version: pkg.Version}
}

// Key is the deps.dev question for a package.
func Key(pkg *inventory.Package) registry.Key {
	return registry.Key{Eco: pkg.Ecosystem, Name: pkg.Name, Version: pkg.Version}
}

// mirrors are public copies of the npm registry.
var mirrors = []string{"registry.npmmirror.com", "registry.npm.taobao.org", "r.cnpmjs.org", "registry.nlark.com", "cdn.npmmirror.com", "mirrors.huaweicloud.com", "mirrors.cloud.tencent.com"}

func publicAddress(resolved string) bool {
	return npm.DefaultRegistry(resolved) || slices.ContainsFunc(mirrors, func(m string) bool { return strings.Contains(resolved, "://"+m+"/") })
}

// privacy decides which names stay on this computer.
type privacy struct {
	patterns  []string
	goPrivate []string
	own       map[string]bool // names of the project's packages
	scopes    map[string]bool // scopes only the project's private packages use
}

func newPrivacy(p *inventory.Project, patterns []string) *privacy {
	x := &privacy{patterns: patterns, goPrivate: registry.GoPrivate(), own: map[string]bool{}, scopes: map[string]bool{}}
	published := map[string]bool{}
	for _, m := range p.Manifests {
		if m.Name == "" {
			continue
		}
		x.own[m.Name] = true
		if scope, _, ok := strings.Cut(m.Name, "/"); ok && m.Ecosystem == inventory.NPM {
			if m.Private {
				x.scopes[scope] = true
			} else {
				published[scope] = true
			}
		}
	}
	for s := range published {
		delete(x.scopes, s)
	}
	return x
}

// Reasons why a package is not looked up. They are shown in reports.
const (
	WhyListed   = "listed as private in .packgo.yml"
	WhyGo       = "matches GOPRIVATE"
	WhyRegistry = "comes from a private registry"
	WhyScope    = "has the scope of this project's private packages"
	WhyOwn      = "is a package of this project"
	WhySource   = "does not come from a registry"
)

// why returns the reason to keep a name private, "" if it is public. proven
// says that the lock file names the public registry.
func (x *privacy) why(eco inventory.Ecosystem, name string, proven bool, s *inventory.Settings) string {
	for _, p := range x.patterns {
		if scanner.Glob(p, name) {
			return WhyListed
		}
	}
	if eco == inventory.Go {
		if registry.MatchGoPrivate(x.goPrivate, name) {
			return WhyGo
		}
		if x.own[name] {
			return WhyOwn
		}
		return ""
	}
	if proven {
		return ""
	}
	if x.own[name] {
		return WhyOwn
	}
	if !s.PublicRegistry(name) && lists.Rank(name) == 0 {
		return WhyRegistry
	}
	if scope, _, ok := strings.Cut(name, "/"); ok && x.scopes[scope] {
		return WhyScope
	}
	return ""
}

// Collect asks the services about everything that may be asked. Failures are
// kept in Errors; the error it returns is only the context's.
func Collect(ctx context.Context, h *httpx.Client, p *inventory.Project, g *deps.Graph, opts Options) (*Facts, error) {
	f := &Facts{
		Private: map[*inventory.Package]string{}, PrivateNames: map[string]string{},
		NPM: map[string]*registry.NPMVersion{}, Gone: map[string]bool{}, Latest: map[string]*registry.NPMVersion{}, Unknown: map[string]bool{},
		Infos: map[registry.Key]registry.Info{}, Go: map[string]*registry.GoModule{}, Major: map[string]GoMajor{}, Repos: map[string]registry.Repo{},
		Vulns: map[advisory.Query][]*advisory.Vuln{}, Safe: map[advisory.Query]string{}, Before: map[string][]*registry.NPMVersion{}, Similar: map[string]Lookalike{},
		Errors: map[Purpose]error{}, Client: &registry.Client{H: h}, adv: &advisory.Client{H: h}, goes: map[string][]*advisory.Vuln{}, newer: map[string]string{},
	}
	x := newPrivacy(p, opts.Private)
	settings := map[*inventory.Lockfile]*inventory.Settings{}
	for _, m := range p.Manifests {
		if m.Lock != nil {
			settings[m.Lock] = m.Settings
		}
	}
	var asked []*inventory.Package // one per version
	seen := map[advisory.Query]bool{}
	for _, pkg := range p.Packages("") {
		why := ""
		switch {
		case pkg.Source != inventory.FromRegistry:
			why = WhySource
		case pkg.Ecosystem == inventory.NPM && pkg.Resolved != "" && !publicAddress(pkg.Resolved) && lists.Rank(pkg.Name) == 0:
			why = WhyRegistry
			if w := x.why(pkg.Ecosystem, pkg.Name, false, nil); w == WhyListed {
				why = w
			}
		default:
			why = x.why(pkg.Ecosystem, pkg.Name, pkg.Resolved != "" && publicAddress(pkg.Resolved), settings[pkg.Lock])
		}
		if why != "" {
			f.Private[pkg] = why
			continue
		}
		if q := Query(pkg); !seen[q] && pkg.Version != "" {
			seen[q] = true
			asked = append(asked, pkg)
		}
	}
	direct := map[registry.Key]bool{} // by name, without a version
	unlocked := map[string]bool{}     // names that npm may not have at all
	for _, m := range p.Manifests {
		for _, d := range m.Deps {
			if d.Source != inventory.FromRegistry || d.Group == inventory.Indirect {
				continue
			}
			why := ""
			if d.Package != nil {
				why = f.Private[d.Package]
			} else {
				why = x.why(m.Ecosystem, d.Real, false, m.Settings)
			}
			if why != "" {
				f.PrivateNames[d.Real] = why
				continue
			}
			direct[registry.Key{Eco: m.Ecosystem, Name: d.Real}] = true
			if d.Package == nil {
				unlocked[d.Real] = true
			}
		}
	}
	// What is private stays private for whoever asks later, such as the plan.
	f.Client.Held = map[registry.Key]bool{}
	for pkg := range f.Private {
		f.Client.Held[registry.Key{Eco: pkg.Ecosystem, Name: pkg.Name}] = true
	}
	for _, m := range p.Manifests {
		for _, d := range m.Deps {
			if f.PrivateNames[d.Real] != "" {
				f.Client.Held[registry.Key{Eco: m.Ecosystem, Name: d.Real}] = true
			}
		}
	}
	for _, pkg := range asked { // the same name, from the public registry
		delete(f.Client.Held, registry.Key{Eco: pkg.Ecosystem, Name: pkg.Name})
	}

	var wg sync.WaitGroup
	f.Few = !opts.wants(aboutAll...)
	found, dates, versions := make(chan struct{}), make(chan struct{}), make(chan struct{})
	wg.Go(func() { f.vulns(ctx, asked, opts.GoVersions, found) })
	wg.Go(func() { defer close(dates); f.dates(ctx, asked) })
	wg.Go(func() {
		defer close(versions)
		if !f.Few {
			f.versions(ctx, asked)
			return
		}
		// deps.dev doesn't know a version that was taken down. It also
		// doesn't know the newest ones yet, so the registry has the last word.
		<-dates
		f.versions(ctx, slices.DeleteFunc(slices.Clone(asked), func(pkg *inventory.Package) bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.Infos[Key(pkg)].Known
		}))
		<-found
	})
	if !opts.wants(aboutNewest...) {
		maps.DeleteFunc(direct, func(k registry.Key, _ bool) bool { return k.Eco == inventory.Go || !unlocked[k.Name] })
	}
	wg.Go(func() {
		f.newest(ctx, asked, direct, &opts)
		if opts.wants("upkeep.abandoned") {
			f.repos(ctx, direct)
		}
	})
	if opts.wants("supply.provenance-lost") {
		wg.Go(func() { <-dates; <-versions; f.before(ctx, asked, opts.Now) })
	}
	if opts.wants("supply.similar-name") {
		wg.Go(func() { f.similar(ctx, direct) })
	}
	if opts.Ready != nil {
		wg.Go(func() { <-versions; opts.Ready(f) })
	}
	wg.Wait()
	return f, ctx.Err()
}

func goQuery(version string) advisory.Query {
	return advisory.Query{Eco: inventory.Go, Name: "stdlib", Version: version}
}

// vulns closes ready as soon as the vulnerabilities are there. The versions
// that fix them follow.
func (f *Facts) vulns(ctx context.Context, asked []*inventory.Package, goes []string, ready chan struct{}) {
	var qs []advisory.Query
	for _, pkg := range asked {
		qs = append(qs, Query(pkg))
	}
	for _, v := range goes {
		qs = append(qs, goQuery(v))
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	f.adv.Hit = func(eco inventory.Ecosystem, name string) {
		if name != "stdlib" { // safe will want them
			wg.Go(func() { _, _ = f.Client.Releases(ctx, eco, name) })
		}
	}
	found, err := f.adv.Lookup(ctx, qs)
	f.adv.Hit = nil
	if err != nil {
		f.fail(Vulns, err)
		close(ready)
		return
	}
	f.fail(Attacks, f.adv.Attacks)
	for _, v := range goes { // several modules can name the same one
		if q := goQuery(v); f.goes[v] == nil {
			f.goes[v] = found[q]
			delete(found, q)
		}
	}
	f.Vulns = found
	close(ready)
	f.safe(ctx, found)
}

// GoVersion looks up the vulnerabilities of a Go release.
func (f *Facts) GoVersion(ctx context.Context, version string) ([]*advisory.Vuln, error) {
	if vs, ok := f.goes[version]; ok {
		return vs, nil
	}
	q := goQuery(version)
	found, err := f.adv.Lookup(ctx, []advisory.Query{q})
	return found[q], err
}

// Lookup asks for the vulnerabilities of further versions.
func (f *Facts) Lookup(ctx context.Context, qs []advisory.Query) (map[advisory.Query][]*advisory.Vuln, error) {
	qs = slices.DeleteFunc(slices.Clone(qs), func(q advisory.Query) bool { return f.Client.Held[registry.Key{Eco: q.Eco, Name: q.Name}] })
	return f.adv.Check(ctx, qs)
}

// Prerelease reports whether a version is a preview.
func Prerelease(eco inventory.Ecosystem, v string) bool { return prerelease(eco, v) }

// safe finds the nearest release that fixes everything known. The fixed
// version of one advisory can have the next one, so every candidate is looked
// up again.
func (f *Facts) safe(ctx context.Context, found map[advisory.Query][]*advisory.Vuln) {
	type state struct {
		q        advisory.Query
		releases []registry.Release
		at       string
		done     bool
	}
	var open []*state
	for q, vs := range found {
		if slices.ContainsFunc(vs, func(v *advisory.Vuln) bool { return v.Malware }) {
			continue
		}
		if at := highestFix(q, vs); at != "" {
			open = append(open, &state{q: q, at: at})
		}
	}
	slices.SortFunc(open, func(a, b *state) int { return cmp.Compare(a.q.Name+"@"+a.q.Version, b.q.Name+"@"+b.q.Version) })
	_ = httpx.Each(ctx, len(open), func(i int) error {
		s := open[i]
		s.releases = f.Releases(ctx, s.q.Eco, s.q.Name)
		return nil
	})
	for range 5 {
		var qs []advisory.Query
		for _, s := range open {
			if s.done {
				continue
			}
			s.at = atLeast(s.q.Eco, s.releases, s.at)
			qs = append(qs, advisory.Query{Eco: s.q.Eco, Name: s.q.Name, Version: s.at})
		}
		if len(qs) == 0 {
			break
		}
		again, err := f.adv.Check(ctx, qs)
		if err != nil {
			f.fail(Vulns, err)
			return
		}
		for _, s := range open {
			if s.done {
				continue
			}
			q := advisory.Query{Eco: s.q.Eco, Name: s.q.Name, Version: s.at}
			next := highestFix(q, again[q])
			if next == "" || compare(q.Eco, next, s.at) <= 0 {
				s.done = true // clean, or what is left has no fix
				f.Safe[s.q] = s.at
				continue
			}
			s.at = next
		}
	}
}

func highestFix(q advisory.Query, vs []*advisory.Vuln) string {
	best := ""
	for _, v := range vs {
		if v.Fixed != "" && (best == "" || compare(q.Eco, v.Fixed, best) > 0) {
			best = v.Fixed
		}
	}
	return best
}

func compare(eco inventory.Ecosystem, a, b string) int {
	if eco == inventory.Go {
		return gosemver.Compare(a, b)
	}
	c, _ := semver.Compare(a, b)
	return c
}

// atLeast returns the lowest real release that is not older than v. An
// advisory can name a fixed version that was never published.
func atLeast(eco inventory.Ecosystem, releases []registry.Release, v string) string {
	best := ""
	for _, r := range releases {
		if r.Version == v {
			return v
		}
		if prerelease(eco, r.Version) || r.Deprecated || compare(eco, r.Version, v) < 0 {
			continue
		}
		if best == "" || compare(eco, r.Version, best) < 0 {
			best = r.Version
		}
	}
	if best == "" {
		return v
	}
	return best
}

func prerelease(eco inventory.Ecosystem, v string) bool {
	if eco == inventory.Go {
		return gosemver.Prerelease(v) != ""
	}
	x, ok := semver.Parse(v)
	return !ok || len(x.Pre) > 0
}

func (f *Facts) dates(ctx context.Context, asked []*inventory.Package) {
	var keys []registry.Key
	for _, pkg := range asked {
		keys = append(keys, Key(pkg))
	}
	infos, err := f.Client.Infos(ctx, keys)
	f.fail(Dates, err)
	f.mu.Lock()
	for k, v := range infos {
		f.Infos[k] = v
	}
	f.mu.Unlock()
}

func (f *Facts) versions(ctx context.Context, asked []*inventory.Package) {
	var list []*inventory.Package
	for _, pkg := range asked {
		if pkg.Ecosystem == inventory.NPM {
			list = append(list, pkg)
		}
	}
	_ = httpx.Each(ctx, len(list), func(i int) error {
		pkg := list[i]
		v, err := f.Client.NPMVersion(ctx, pkg.Name, pkg.Version)
		if errors.Is(err, httpx.ErrNotFound) {
			newest, err := f.Client.NPMNewest(ctx, pkg.Name)
			if err != nil && !errors.Is(err, httpx.ErrNotFound) {
				f.fail(Versions, err)
				return nil
			}
			f.mu.Lock()
			f.Gone[pkg.ID()] = err != nil
			if err == nil && f.Latest[pkg.Name] == nil {
				f.Latest[pkg.Name] = &registry.NPMVersion{Name: pkg.Name, Version: newest}
			}
			f.mu.Unlock()
			return nil
		}
		if err != nil {
			f.fail(Versions, err)
			return nil
		}
		f.mu.Lock()
		f.NPM[pkg.ID()] = v
		f.mu.Unlock()
		return nil
	})
}

func (f *Facts) newest(ctx context.Context, asked []*inventory.Package, direct map[registry.Key]bool, opts *Options) {
	var names []registry.Key
	for k := range direct {
		names = append(names, k)
	}
	for _, pkg := range asked { // retractions matter for every module
		if k := (registry.Key{Eco: pkg.Ecosystem, Name: pkg.Name}); pkg.Ecosystem == inventory.Go && !direct[k] && opts.wants("upkeep.retracted") {
			names = append(names, k)
		}
	}
	var latest []registry.Key
	_ = httpx.Each(ctx, len(names), func(i int) error {
		k := names[i]
		if k.Eco == inventory.Go {
			m, err := f.Client.GoModule(ctx, k.Name)
			if errors.Is(err, httpx.ErrNotFound) {
				return nil
			} else if err != nil {
				f.fail(Newest, err)
				return nil
			}
			var major GoMajor
			if direct[k] && opts.wants("upkeep.major-behind", "upkeep.abandoned") {
				if major.Path, major.Version, err = f.Client.GoNextMajor(ctx, k.Name); err != nil {
					f.fail(Newest, err)
				}
			}
			f.mu.Lock()
			f.Go[k.Name] = m
			if major.Path != "" {
				f.Major[k.Name] = major
			}
			f.mu.Unlock()
			return nil
		}
		version, err := opts.Newest[k.Name], error(nil)
		if version == "" {
			version, err = f.Client.NPMNewest(ctx, k.Name)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case errors.Is(err, httpx.ErrNotFound):
			f.Unknown[k.Name] = true
		case err == nil:
			latest = append(latest, registry.Key{Eco: inventory.NPM, Name: k.Name, Version: version})
		case f.Errors[Newest] == nil && !errors.Is(err, context.Canceled):
			f.Errors[Newest] = err
		}
		return nil
	})
	infos, err := f.Client.Infos(ctx, latest)
	f.fail(Dates, err)
	_ = httpx.Each(ctx, len(latest), func(i int) error {
		k := latest[i]
		v := &registry.NPMVersion{Name: k.Name, Version: k.Version, Deprecated: infos[k].Deprecated, Repo: infos[k].Repo}
		if !infos[k].Known { // deps.dev needs a while for the newest releases
			if known, err := f.Client.NPMVersion(ctx, k.Name, k.Version); err == nil {
				v = known
			} else if !errors.Is(err, httpx.ErrNotFound) {
				f.fail(Newest, err)
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if info, ok := infos[k]; ok {
			f.Infos[k] = info
		}
		f.Latest[k.Name] = v
		return nil
	})
}

// Newest returns a package's newest version and its date.
func (f *Facts) Newest(eco inventory.Ecosystem, name string) (version string, published time.Time) {
	if eco == inventory.Go {
		if m := f.Go[name]; m != nil {
			return m.Latest, m.Published
		}
		return "", time.Time{}
	}
	if v := f.Latest[name]; v != nil {
		return v.Version, f.Infos[registry.Key{Eco: eco, Name: name, Version: v.Version}].Published
	}
	return "", time.Time{}
}

// Repo finds the source repository of a package.
func (f *Facts) Repo(eco inventory.Ecosystem, name string) string {
	version, _ := f.Newest(eco, name)
	if i := f.Infos[registry.Key{Eco: eco, Name: name, Version: version}]; i.Repo != "" {
		return i.Repo
	}
	if v := f.Latest[name]; v != nil && eco == inventory.NPM {
		return v.Repo
	}
	if parts := strings.Split(name, "/"); eco == inventory.Go && parts[0] == "github.com" && len(parts) >= 3 {
		return strings.ToLower(strings.Join(parts[:3], "/"))
	}
	return ""
}

// Stale is how old a package's newest release has to be before PackGO asks
// whether anybody still looks after it.
const Stale = 3 * 365 * 24 * time.Hour

func (f *Facts) repos(ctx context.Context, direct map[registry.Key]bool) {
	var ids []string
	f.mu.Lock() // others still add to what Newest and Repo read
	for k := range direct {
		if _, at := f.Newest(k.Eco, k.Name); !at.IsZero() && time.Since(at) > Stale {
			if r := f.Repo(k.Eco, k.Name); r != "" {
				ids = append(ids, r)
			}
		}
	}
	f.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	repos, err := f.Client.Repos(ctx, ids)
	f.fail(Dates, err)
	f.Repos = repos
}

// Recent is how new a release has to be for a lost provenance to matter: an
// attack that is older has an advisory by now.
const Recent = 180 * 24 * time.Hour

func (f *Facts) before(ctx context.Context, asked []*inventory.Package, now time.Time) {
	type release struct {
		*inventory.Package
		at time.Time
	}
	var list []release
	f.mu.Lock() // dates of other versions still come in
	for _, pkg := range asked {
		if v := f.NPM[pkg.ID()]; v != nil && !v.Provenance {
			if at := f.Infos[Key(pkg)].Published; !at.IsZero() && now.Sub(at) < Recent {
				list = append(list, release{pkg, at})
			}
		}
	}
	f.mu.Unlock()
	_ = httpx.Each(ctx, len(list), func(i int) error {
		pkg := list[i]
		releases, err := f.Client.Releases(ctx, pkg.Ecosystem, pkg.Name)
		if err != nil {
			if !errors.Is(err, httpx.ErrNotFound) {
				f.fail(Versions, err)
			}
			return nil
		}
		at := pkg.at
		var out []*registry.NPMVersion
		newest := !slices.ContainsFunc(releases, func(r registry.Release) bool {
			c, ok := semver.Compare(r.Version, pkg.Version)
			return ok && c > 0 && r.Published.Before(at) && !prerelease(pkg.Ecosystem, r.Version)
		})
		for _, r := range slices.Backward(releases) {
			// An older major version is often patched from another branch,
			// without the CI job of the newest one.
			if !r.Published.Before(at) || prerelease(pkg.Ecosystem, r.Version) || !newest && !sameMajor(r.Version, pkg.Version) {
				continue
			}
			v, err := f.Client.NPMVersion(ctx, pkg.Name, r.Version)
			if err != nil {
				continue
			}
			if out = append(out, v); len(out) == 3 {
				break
			}
		}
		f.mu.Lock()
		f.Before[pkg.ID()] = out
		f.mu.Unlock()
		return nil
	})
}

func sameMajor(a, b string) bool {
	x, ok1 := semver.Parse(a)
	y, ok2 := semver.Parse(b)
	return ok1 && ok2 && x.Major == y.Major && (x.Major > 0 || x.Minor == y.Minor)
}

func (f *Facts) similar(ctx context.Context, direct map[registry.Key]bool) {
	var names, others []string
	for k := range direct {
		if k.Eco != inventory.NPM || lists.Rank(k.Name) > 0 {
			continue
		}
		if other, ok := lists.Similar(k.Name); ok {
			names, others = append(names, k.Name), append(others, other)
		}
	}
	_ = httpx.Each(ctx, len(names), func(i int) error {
		own, err1 := f.Client.Downloads(ctx, names[i])
		other, err2 := f.Client.Downloads(ctx, others[i])
		if err1 != nil || err2 != nil {
			return nil
		}
		f.mu.Lock()
		f.Similar[names[i]] = Lookalike{others[i], own, other}
		f.mu.Unlock()
		return nil
	})
}
