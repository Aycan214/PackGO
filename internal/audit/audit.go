// Package audit runs a whole check: read the project, ask the services, apply
// the rules and make the plan.
package audit

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"

	"github.com/Aycan214/packgo/internal/deps"
	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/plan"
	"github.com/Aycan214/packgo/internal/project"
	"github.com/Aycan214/packgo/internal/reach"
	"github.com/Aycan214/packgo/internal/rules"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/usage"
)

// Rules lists every rule, in category order.
func Rules() []scanner.Rule { return rules.All() }

// Options selects what to check.
type Options struct {
	Target     string
	Only, Skip []string // categories or rule IDs
	Offline    bool
	Production bool
	Cooldown   time.Duration // 0 means DefaultCooldown
	Private    []string
	Keep       []string
	Allow      []string // licenses
	Deny       []string
	Ignore     []scanner.Suppression // findings that were accepted
	Now        time.Time
	Client     *httpx.Client // nil makes one
	// Progress is told what is being done, for people who wait.
	Progress func(string)
}

// DefaultCooldown is how old a release should be. Most malicious ones are
// found sooner.
const DefaultCooldown = 3 * 24 * time.Hour

// Select resolves --only and --skip to the rules that run. An unknown name is
// an error, so a typo never turns a check off.
func Select(only, skip []string) (map[string]bool, []scanner.Category, error) {
	known := map[string]bool{}
	for _, c := range scanner.AllCategories {
		known[string(c)] = true
	}
	for _, r := range Rules() {
		known[r.ID] = true
	}
	for _, name := range slices.Concat(only, skip) {
		if !known[name] {
			return nil, nil, fmt.Errorf("unknown check or rule %q (see packgo rules)", name)
		}
	}
	on := map[string]bool{}
	var cats []scanner.Category
	for _, r := range Rules() {
		cat := string(r.Category)
		on[r.ID] = (len(only) == 0 || slices.Contains(only, cat) || slices.Contains(only, r.ID)) && !slices.Contains(skip, cat) && !slices.Contains(skip, r.ID)
		if on[r.ID] && !slices.Contains(cats, r.Category) {
			cats = append(cats, r.Category)
		}
	}
	if len(cats) == 0 {
		return nil, nil, errors.New("--only and --skip leave nothing to check")
	}
	return on, cats, nil
}

// Result is a report and what it was made from, for fix and why.
type Result struct {
	Report *scanner.Report
	Input  *rules.Input
	Tree   *project.Tree
	// Expired and Unused are ignore entries that did nothing.
	Expired, Unused []scanner.Suppression
}

// Run checks a project. The error is only set if there is nothing to report
// about, for example because the folder doesn't exist.
func Run(ctx context.Context, opts Options) (*Result, error) {
	on, cats, err := Select(opts.Only, opts.Skip)
	if err != nil {
		return nil, err
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	say := opts.Progress
	if say == nil {
		say = func(string) {}
	}
	rep := &scanner.Report{Target: opts.Target, StartedAt: time.Now(), Rules: Rules(), Offline: opts.Offline,
		Coverage: scanner.Coverage{Manifests: []string{}, Lockfiles: []string{}, Unreadable: []scanner.Unreadable{}}}
	res := &Result{Report: rep}
	finish := func() (*Result, error) {
		rep.Interrupted = ctx.Err() != nil
		rep.FinishedAt = time.Now()
		rep.Finish()
		return res, nil
	}

	say(i18n.T("Reading the project"))
	p, tree, err := project.Load(ctx, opts.Target)
	if err != nil {
		if ctx.Err() != nil {
			return finish()
		}
		return nil, err
	}
	res.Tree = tree
	h := opts.Client
	if h == nil {
		h = httpx.New(httpx.Options{Offline: opts.Offline})
	}
	// The source code is read while the answers come in.
	var wg sync.WaitGroup
	defer wg.Wait()
	texts := usage.NewTexts(tree)
	if slices.ContainsFunc(p.Manifests, func(m *inventory.Manifest) bool { return m.Ecosystem == inventory.NPM }) {
		wg.Go(func() { texts.ReadAhead(ctx) })
	}
	unlocked := slices.ContainsFunc(p.Manifests, func(m *inventory.Manifest) bool { return m.Ecosystem == inventory.NPM && m.Lock == nil })
	if unlocked {
		say(i18n.T("Working out the versions, since there is no lock file"))
	}
	newest, stuck := facts.WorkOut(ctx, h, p, opts.Private)
	if ctx.Err() != nil {
		return finish()
	}
	in := &rules.Input{Project: p, Graph: deps.New(p), OwnLicense: ownLicense(p, tree),
		Reach: map[*inventory.Manifest]*reach.Graph{}, GoVersions: map[*inventory.Manifest]rules.GoVersion{},
		Options: rules.Options{Cooldown: cmp.Or(opts.Cooldown, DefaultCooldown), Now: opts.Now, Keep: opts.Keep, LicenseAllow: opts.Allow, LicenseDeny: opts.Deny, Production: opts.Production}}
	res.Input = in
	cover(rep, p)
	if len(p.Manifests) == 0 {
		return finish()
	}

	say(i18n.Tf("Looking up %d packages", rep.Coverage.Packages))
	// What the source code of npm packages means depends on what the registry
	// knows about commands and peers.
	var err1, err2 error
	wg.Go(func() { in.Go, err2 = usage.AnalyzeGo(ctx, p, tree) })
	releases := map[*inventory.Manifest]goRelease{}
	var goes []string
	for _, m := range p.Manifests {
		if m.Ecosystem == inventory.Go {
			if g := releaseOf(m, tree); g.Version != "" {
				releases[m] = g
				goes = append(goes, g.ask)
			}
		}
	}
	ready := func(f *facts.Facts) {
		look := func() {
			enrich(p, f)
			in.NPM, err1 = usage.AnalyzeNPM(ctx, p, tree, usage.Options{Bins: bins(f), Facts: known(f), Texts: texts})
		}
		look()
		if f.Few {
			for _, all := range []bool{false, true} {
				if err1 == nil && f.Details(ctx, doubtful(in, f, all)) {
					look()
				}
			}
		}
	}
	in.Facts, err = facts.Collect(ctx, h, p, in.Graph, facts.Options{Private: opts.Private, Now: opts.Now, Offline: opts.Offline, Wants: func(rule string) bool { return on[rule] }, GoVersions: goes, Newest: newest, Ready: ready})
	say(i18n.T("Reading the source code"))
	wg.Wait()
	if err != nil || err1 != nil || err2 != nil {
		return finish()
	}
	if err := goDetails(ctx, in, releases); err != nil {
		return finish()
	}
	for _, u := range in.NPM {
		rep.Coverage.SourceFiles += u.Sources
	}
	for _, u := range in.Go {
		rep.Coverage.SourceFiles += u.Sources
	}

	say(i18n.T("Judging what was found"))
	for _, f := range rules.Run(in) {
		if on[f.RuleID] {
			rep.Findings = append(rep.Findings, f)
		}
	}
	// Before the plan: it must not tell anybody to fix what they accepted.
	var unused []scanner.Suppression
	res.Expired, unused = rep.ApplySuppressions(opts.Ignore, opts.Now)
	rep.Finish()
	rep.Plan = plan.Build(ctx, in, rep.Findings)
	rep.Packages = list(in, rep.Findings)
	rep.Checks = checks(in, cats, on, stuck)
	for _, x := range unused {
		// An entry for a rule that didn't run or couldn't is not useless.
		ran := func(r scanner.Rule) bool {
			prefix, all := strings.CutSuffix(x.Rule, "*")
			return (r.ID == x.Rule || all && strings.HasPrefix(r.ID, prefix)) && on[r.ID] && slices.ContainsFunc(rep.Checks, func(c scanner.CheckResult) bool {
				return c.ID == string(r.Category) && c.Status != scanner.StatusSkipped && c.Status != scanner.StatusError
			})
		}
		if slices.ContainsFunc(rep.Rules, ran) {
			res.Unused = append(res.Unused, x)
		}
	}
	coverPrivate(rep, in)
	if err := in.Facts.Errors[facts.Advice]; err != nil && len(rep.Plan) > 0 {
		why := scanner.Clean(err.Error())
		if errors.Is(err, httpx.ErrOffline) {
			why = i18n.T("PackGO is offline")
		}
		rep.Unconfirmed = i18n.Tf("not everything about the suggested versions could be looked up (%s), so the plan is not confirmed; run PackGO again later before you follow it", why)
		rep.Notes = append(rep.Notes, rep.Unconfirmed)
	}
	stands := map[inventory.Stand][]string{}
	for _, m := range p.Manifests {
		if m.Lock != nil && m.Lock.Stand != 0 && m.Parent == nil {
			stands[m.Lock.Stand] = append(stands[m.Lock.Stand], m.Path)
		}
	}
	if list := stands[inventory.WorkedOut]; len(list) > 0 {
		rep.Notes = append(rep.Notes, i18n.Tf("%s has no lock file, so PackGO checked the versions that an install would bring today; an older installation can have others", some(list)))
	}
	if list := stands[inventory.Installed]; len(list) > 0 {
		rep.Notes = append(rep.Notes, i18n.Tf("%s has no lock file, so PackGO checked what is in node_modules now", some(list)))
	}
	for _, l := range p.Locks {
		var list []string
		for _, m := range p.Manifests {
			for _, d := range m.Deps {
				if l.Beside != nil && m.Lock == l.Beside && d.Package != nil && !slices.Contains(list, scanner.Clean(d.Name)) {
					if _, ok := l.Importers[m.Dir][d.Name]; ok {
						list = append(list, scanner.Clean(d.Name))
					}
				}
			}
		}
		if len(list) > 0 {
			rep.Notes = append(rep.Notes, i18n.Tf("%s doesn't have %s, so PackGO checked the versions that an install would bring today", l.Beside.Path, some(list)))
		}
	}
	for _, s := range h.Stats() {
		src := scanner.Source{Name: s.Name, URL: "https://" + s.Host, Requests: s.Requests, Cached: s.Cached}
		if s.Err != nil {
			src.Error = s.Err.Error()
		}
		rep.Sources = append(rep.Sources, src)
	}
	slices.SortFunc(rep.Sources, func(a, b scanner.Source) int { return cmp.Compare(a.Name, b.Name) })
	return finish()
}

func cover(rep *scanner.Report, p *inventory.Project) {
	c := &rep.Coverage
	direct := map[string]bool{}
	for _, m := range p.Manifests {
		c.Manifests = append(c.Manifests, m.Path)
		if m.Problem != "" {
			c.Unreadable = append(c.Unreadable, scanner.Unreadable{Path: m.Path, Reason: m.Problem})
		}
		for _, d := range m.Deps {
			if d.Group != inventory.Indirect {
				direct[string(m.Ecosystem)+" "+d.Real] = true
			}
		}
	}
	for _, l := range p.Locks {
		if !slices.Contains(c.Manifests, l.Path) {
			c.Lockfiles = append(c.Lockfiles, l.Path)
		}
		if l.Problem != "" {
			c.Unreadable = append(c.Unreadable, scanner.Unreadable{Path: l.Path, Reason: l.Problem, Fix: l.Fix})
		}
	}
	seen := map[string]bool{}
	for _, pkg := range p.Packages("") {
		if pkg.Source != inventory.FromProject {
			seen[string(pkg.Ecosystem)+" "+pkg.ID()] = true
		}
	}
	c.Direct, c.Packages = len(direct), len(seen)
	c.Examples = p.Skipped
}

func coverPrivate(rep *scanner.Report, in *rules.Input) {
	c := &rep.Coverage
	names := map[string]string{}
	for pkg, why := range in.Facts.Private {
		if why != facts.WhySource && why != facts.WhyOwn {
			names[pkg.Name] = why
		}
	}
	for name, why := range in.Facts.PrivateNames {
		if why != facts.WhySource && why != facts.WhyOwn {
			names[name] = why
		}
	}
	for name, why := range names {
		c.Private = append(c.Private, scanner.Clean(name)+": "+i18n.T(why))
	}
	slices.Sort(c.Private)
	if in.Facts.Errors[facts.Dates] == nil {
		seen := map[string]bool{}
		for _, pkg := range in.Project.Packages("") {
			_, private := in.Facts.Private[pkg]
			if i, ok := in.Facts.Infos[facts.Key(pkg)]; !private && ok && !i.Known && in.Facts.NPM[pkg.ID()] == nil && !seen[pkg.ID()] {
				seen[pkg.ID()] = true
				c.NotFound = append(c.NotFound, scanner.Clean(pkg.ID()))
			}
		}
	}
}

// enrich copies what only the registry knows into the inventory: some lock
// files leave out the peer dependencies.
func enrich(p *inventory.Project, f *facts.Facts) {
	for _, pkg := range p.Packages(inventory.NPM) {
		v := f.NPM[pkg.ID()]
		if v == nil {
			continue
		}
		if len(pkg.Peers)+len(pkg.OptionalPeers) == 0 {
			pkg.Peers, pkg.OptionalPeers = v.Peers, v.OptionalPeers
		}
		if len(pkg.Bin) == 0 {
			pkg.Bin = v.Bin
		}
	}
}

// doubtful lists the packages to ask the registry about before a vulnerable
// one counts as unused: first the package itself, whose commands may be what
// the project needs it for, then all, because one of them may ask for it as a
// peer. Many lock files have the peers.
func doubtful(in *rules.Input, f *facts.Facts, all bool) []*inventory.Package {
	var out []*inventory.Package
	for _, m := range in.Project.Manifests {
		r := in.NPM[m]
		if r == nil || r.Sources == 0 || m.Lock == nil {
			continue
		}
		for _, d := range m.Deps {
			u := r.Uses[d.Name]
			if u == nil || d.Package == nil || d.Group == inventory.Dev || len(f.Vulns[facts.Query(d.Package)]) == 0 || len(in.Graph.Parents(d.Package)) > 0 {
				continue
			}
			if !all && (u.Verdict == usage.Unused || u.Verdict == usage.Unclear) {
				out = append(out, d.Package)
			}
			if all && u.Verdict == usage.Unused && !slices.ContainsFunc(m.Lock.Packages, func(pkg *inventory.Package) bool { return len(pkg.Peers) > 0 && f.NPM[pkg.ID()] == nil }) {
				out = append(out, m.Lock.Packages...)
				break
			}
		}
	}
	return out
}

func bins(f *facts.Facts) func(*inventory.Package) ([]string, bool) {
	return func(pkg *inventory.Package) ([]string, bool) {
		if v := f.NPM[pkg.ID()]; v != nil {
			return v.Bin, true
		}
		return nil, false
	}
}

func known(f *facts.Facts) func(*inventory.Package) (usage.Known, bool) {
	return func(pkg *inventory.Package) (usage.Known, bool) {
		v := f.NPM[pkg.ID()]
		if v == nil {
			return usage.Known{}, false
		}
		return usage.Known{Types: v.Types, Stub: strings.HasPrefix(v.Name, "@types/") && strings.Contains(v.Deprecated, "stub types definition")}, true
	}
}

// goDetails builds the import graph of modules that have vulnerabilities, and
// looks up the Go version.
func goDetails(ctx context.Context, in *rules.Input, releases map[*inventory.Manifest]goRelease) error {
	for _, m := range in.Project.Manifests {
		u := in.Go[m]
		if u == nil {
			continue
		}
		v, ok := releases[m]
		if ok {
			vulns, err := in.Facts.GoVersion(ctx, v.ask)
			if err != nil {
				if in.Facts.Errors[facts.Vulns] == nil {
					in.Facts.Errors[facts.Vulns] = err
				}
			}
			v.Vulns = vulns
			in.GoVersions[m] = v.GoVersion
		}
		wanted := len(v.Vulns) > 0
		for _, d := range m.Deps {
			wanted = wanted || d.Package != nil && len(in.Facts.Vulns[facts.Query(d.Package)]) > 0
		}
		if !wanted {
			continue
		}
		g, err := reach.Build(ctx, in.Project.Root, m, u)
		if err != nil {
			return err
		}
		in.Reach[m] = g
		// Without it the answer is only less precise, so errors don't matter.
		var mu sync.Mutex
		wants := slices.DeleteFunc(g.Wanted(), func(v module.Version) bool {
			d := m.Find(v.Path)
			return d == nil || d.Package == nil || in.Facts.Private[d.Package] != ""
		})
		_ = httpx.Each(ctx, len(wants), func(i int) error {
			if data, err := in.Facts.Client.GoMod(ctx, wants[i]); err == nil {
				mu.Lock()
				defer mu.Unlock()
				g.Fetched[wants[i]] = data
			}
			return nil
		})
	}
	return ctx.Err()
}

var (
	dockerGo  = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/)?(?:library/)?golang:(\d+\.\d+(?:\.\d+)?)`)
	setupFile = regexp.MustCompile(`(?m)^\s*go-version-file:\s*['"]?([^'"\s#]+)`)
)

// goRelease is a release of Go that a module is built with.
type goRelease struct {
	rules.GoVersion
	ask string // the version to look up
}

func releaseOf(m *inventory.Manifest, tree *project.Tree) goRelease {
	g := goRelease{GoVersion: goVersion(m, tree)}
	if g.ask = g.Version; strings.Count(g.ask, ".") == 1 {
		// Without a patch number the newest patch is installed. What even that
		// one has was only fixed in a later minor version.
		g.ask += ".999"
	}
	return g
}

// goVersion finds the Go release a module is really built with. go.mod only
// names the oldest one that may be used, unless the CI reads it from there; a
// Dockerfile names the one that builds the image.
func goVersion(m *inventory.Manifest, tree *project.Tree) rules.GoVersion {
	v := rules.GoVersion{Version: cmp.Or(m.Go.Toolchain, m.Go.GoVersion), At: scanner.Place{File: m.Path, Line: m.Go.GoLine}}
	if v.Version == "" || v.Version == "default" || !goNumber.MatchString(v.Version) {
		return rules.GoVersion{}
	}
	for _, f := range tree.Files {
		name := f.Path[strings.LastIndexByte(f.Path, '/')+1:]
		docker := strings.HasPrefix(name, "Dockerfile") || strings.HasPrefix(name, "Containerfile") || strings.HasSuffix(name, ".Dockerfile")
		workflow := strings.HasPrefix(f.Path, ".github/workflows/")
		if !docker && !workflow || docker && m.Dir != "" && !strings.HasPrefix(f.Path, m.Dir+"/") {
			continue
		}
		data, err := tree.Read(f.Path)
		if err != nil {
			continue
		}
		if docker {
			if x := dockerGo.FindSubmatchIndex(data); x != nil {
				version := string(data[x[2]:x[3]])
				if newer(version, v.Version) {
					v.Version, v.At = version, scanner.Place{File: f.Path, Line: 1 + strings.Count(string(data[:x[2]]), "\n")}
				}
				v.Exact = true
			}
			continue
		}
		if x := setupFile.FindSubmatch(data); x != nil && strings.TrimPrefix(string(x[1]), "./") == m.Path {
			v.Exact = true
		}
	}
	return v
}

var goNumber = regexp.MustCompile(`^1\.\d+(\.\d+)?$`)

func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		// "1.22" means the newest patch of 1.22.
		m, n := 999, 999
		if i < len(x) {
			m, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			n, _ = strconv.Atoi(y[i])
		}
		if m != n {
			return m > n
		}
	}
	return false
}

// ownLicense is the project's own license, as far as it is easy to tell.
func ownLicense(p *inventory.Project, tree *project.Tree) string {
	if data, err := tree.Read("package.json"); err == nil {
		var m struct{ License string }
		if json.Unmarshal(data, &m) == nil && m.License != "" {
			return m.License
		}
	}
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE", "COPYING.md"} {
		data, err := tree.Read(name)
		if err != nil {
			continue
		}
		head := strings.ToUpper(string(data[:min(len(data), 2000)]))
		switch {
		case strings.Contains(head, "GNU AFFERO GENERAL PUBLIC LICENSE"):
			return "AGPL-3.0"
		case strings.Contains(head, "GNU GENERAL PUBLIC LICENSE"):
			return "GPL-3.0"
		}
	}
	return "MIT"
}

// checks says for every category whether it could run. A category that could
// not see everything makes the verdict incomplete.
func checks(in *rules.Input, cats []scanner.Category, on map[string]bool, stuck error) []scanner.CheckResult {
	needs := map[scanner.Category][]facts.Purpose{
		scanner.CategoryMalware: {facts.Vulns, facts.Versions},
		scanner.CategoryVuln:    {facts.Vulns},
		scanner.CategorySupply:  {facts.Versions, facts.Dates},
		scanner.CategoryUpkeep:  {facts.Newest, facts.Dates},
		scanner.CategoryLicense: {facts.Dates},
	}
	if on["vuln.exploited"] {
		needs[scanner.CategoryVuln] = append(needs[scanner.CategoryVuln], facts.Attacks)
	}
	declared, broken := 0, 0
	var unread []*inventory.Lockfile
	for _, l := range in.Project.Locks {
		if l.Problem != "" && len(l.Packages) == 0 {
			unread = append(unread, l)
		}
	}
	var unknown []string // manifests without a lock file
	var lacks []string   // packages that a lock file should have
	for _, m := range in.Project.Manifests {
		mine := 0
		for _, d := range m.Deps {
			if d.Source == inventory.FromRegistry && d.Group != inventory.Peer {
				declared++
				if in.Facts.PrivateNames[d.Real] == "" && !in.Facts.Unknown[d.Real] {
					mine++
					if m.Ecosystem == inventory.NPM && m.Locked() && m.Lock.Problem == "" && d.Package == nil && !slices.Contains(lacks, scanner.Clean(d.Name)) {
						lacks = append(lacks, scanner.Clean(d.Name))
					}
				}
			}
		}
		if m.Ecosystem == inventory.NPM && m.Problem == "" && mine > 0 {
			if m.Lock == nil {
				unknown = append(unknown, m.Path)
			}
		}
		if m.Problem != "" || m.Lock != nil && m.Lock.Problem != "" {
			broken++
		}
	}
	missing := map[string]bool{}
	for _, g := range in.Reach {
		for _, x := range g.Missing() {
			missing[x] = true
		}
	}
	var out []scanner.CheckResult
	for _, c := range cats {
		r := scanner.CheckResult{ID: string(c), Name: c.Name(), Category: c, Status: scanner.StatusOK}
		var failed error
		for _, need := range needs[c] {
			if err := in.Facts.Errors[need]; err != nil && (failed == nil || errors.Is(failed, httpx.ErrOffline)) {
				failed = err
			}
		}
		switch {
		case errors.Is(failed, httpx.ErrOffline):
			r.Status, r.Note = scanner.StatusSkipped, i18n.T("needs the internet: run it once without --offline, then the answers are kept")
		case failed != nil:
			r.Status, r.Error = scanner.StatusError, scanner.Clean(failed.Error())
			r.Note = i18n.T("a public service did not answer; try again in a few minutes")
		case declared == 0 && broken == 0:
			r.Status, r.Note = scanner.StatusNotApplicable, i18n.T("the project declares no packages")
		case len(needs[c]) > 0 && len(unread) > 0:
			r.Status, r.Error = scanner.StatusError, scanner.Clean(unread[0].Path+": "+unread[0].Problem)
			r.Note = i18n.T(unread[0].Fix)
		case len(needs[c]) > 0 && len(unknown) > 0 && stuck != nil && !errors.Is(stuck, httpx.ErrOffline):
			r.Status, r.Error = scanner.StatusError, scanner.Clean(stuck.Error())
			r.Note = i18n.Tf("without a lock file nobody knows which versions %s installs, and PackGO could not work them out; create one and run it again", some(unknown))
		case len(needs[c]) > 0 && len(unknown) > 0:
			r.Status, r.Note = scanner.StatusSkipped, i18n.Tf("without a lock file nobody knows which versions %s installs; create one and run it again", some(unknown))
		case len(needs[c]) > 0 && len(lacks) > 0 && stuck != nil && !errors.Is(stuck, httpx.ErrOffline):
			r.Status, r.Error = scanner.StatusError, scanner.Clean(stuck.Error())
			r.Note = i18n.Tf("the lock file doesn't have %s, and PackGO could not work out the versions; bring the lock file up to date and run it again", some(lacks))
		case len(needs[c]) > 0 && len(lacks) > 0 && stuck != nil:
			r.Status, r.Note = scanner.StatusSkipped, i18n.Tf("the lock file doesn't have %s, so nobody knows the versions; bring the lock file up to date and run it again", some(lacks))
		case len(needs[c]) > 0 && len(lacks) > 0:
			r.Note = i18n.Tf("the lock file doesn't have %s, so nobody knows the versions; bring the lock file up to date and run it again", some(lacks))
		case c == scanner.CategoryVuln && len(missing) > 0:
			r.Note = i18n.Tf("the source code of %d Go module(s) is not on this computer, so PackGO can't tell for them whether the vulnerable code is used; go mod download fetches it", len(missing))
		}
		out = append(out, r)
	}
	return out
}

// some names the first of a list.
func some(list []string) string {
	if len(list) > 1 {
		return i18n.Tf("%s and %d more", scanner.Clean(list[0]), len(list)-1)
	}
	return scanner.Clean(list[0])
}

// list describes the declared packages, for the package table.
func list(in *rules.Input, findings []scanner.Finding) []scanner.Package {
	verdicts := map[string]string{}
	order := []string{"keep", "update", "check", "replace", "remove"}
	set := func(k, v string) {
		if slices.Index(order, v) > slices.Index(order, verdicts[k]) {
			verdicts[k] = v
		}
	}
	for _, f := range findings {
		refs := f.Packages
		if f.Package != nil {
			refs = append([]scanner.PackageRef{*f.Package}, refs...)
		}
		for _, r := range refs {
			k := r.Ecosystem + " " + r.Name
			switch f.RuleID {
			case "malware.known", "malware.removed-version", "malware.unknown-name":
				set(k, "remove")
			case "hygiene.unused", "hygiene.unused-dev":
				if f.NeedsReview() {
					set(k, "check")
				} else {
					set(k, "remove")
				}
			case "upkeep.deprecated", "upkeep.abandoned":
				alive := in.Facts.Latest[r.Name]
				switch {
				case !r.Direct || f.Severity == scanner.SeverityInfo:
				case f.RuleID == "upkeep.deprecated" && r.Ecosystem == string(inventory.NPM) && alive != nil && alive.Deprecated == "" && alive.Version != r.Version:
					set(k, "update") // only this version is deprecated
				default:
					set(k, "replace")
				}
			case "vuln.known", "vuln.exploited", "upkeep.major-behind", "upkeep.behind", "upkeep.retracted":
				if f.Severity > scanner.SeverityInfo || f.Category == scanner.CategoryUpkeep {
					set(k, "update")
				}
			case "supply.untrusted-source", "supply.integrity-mismatch", "supply.provenance-lost", "supply.similar-name", "supply.git-dependency", "license.restrictive", "license.not-allowed":
				set(k, "check")
			}
		}
	}
	alone := in.Graph.Alone(in.Project)
	var out []scanner.Package
	for _, m := range in.Project.Manifests {
		for _, d := range m.Deps {
			if d.Group == inventory.Indirect || d.Source == inventory.FromProject {
				continue
			}
			ref := scanner.PackageRef{Ecosystem: string(m.Ecosystem), Name: scanner.Clean(d.Real), Direct: true, Scope: "production"}
			if d.Group == inventory.Dev {
				ref.Scope = "development"
			}
			x := scanner.Package{PackageRef: ref, Manifest: m.Path}
			if d.Package != nil {
				x.Version = scanner.Clean(d.Package.Version)
				x.License = scanner.Clean(in.License(d.Package))
				if at := in.Facts.Infos[facts.Key(d.Package)].Published; !at.IsZero() {
					x.Published = at.Format("2006-01-02")
				}
				x.Brings = alone[d]
				if x.Brings > 0 {
					x.Brings-- // without itself
				}
			}
			x.PURL = rules.PURL(m.Ecosystem, d.Real, x.Version)
			x.Latest, _ = in.Facts.Newest(m.Ecosystem, d.Real)
			x.Decision = cmp.Or(verdicts[x.Ecosystem+" "+x.Name], "keep")
			x.UsedBy = usedBy(in, m, d)
			out = append(out, x)
		}
	}
	return out
}

func usedBy(in *rules.Input, m *inventory.Manifest, d *inventory.Dependency) []string {
	var u *usage.Use
	if r := in.NPM[m]; r != nil {
		u = r.Uses[d.Name]
	} else if g := in.Go[m]; g != nil {
		u = g.Uses[d.Name]
	}
	if u == nil {
		return nil
	}
	var out []string
	for _, list := range [][]usage.Place{u.Code, u.Types, u.Other, u.Tests} {
		for _, p := range list {
			if s := scanner.Place(p).String(); len(out) < 5 && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}
