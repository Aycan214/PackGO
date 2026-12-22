package rules

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/gomod"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/npm"
	"github.com/Aycan214/packgo/internal/registry"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
)

func (r *run) supply() {
	hosts := r.hosts()
	var fresh []scanner.PackageRef
	var freshAt scanner.Place
	for _, pkg := range r.packages() {
		if at := r.Facts.Infos[facts.Key(pkg)].Published; !at.IsZero() && r.Options.Now.Sub(at) < r.Options.Cooldown {
			ref := r.ref(pkg)
			ref.Detail = age(r.Options.Now.Sub(at))
			if len(fresh) == 0 {
				freshAt = r.at(pkg)
			}
			fresh = append(fresh, ref)
		}
		if pkg.Ecosystem != inventory.NPM {
			continue
		}
		r.source(pkg, hosts)
		v := r.Facts.NPM[pkg.ID()]
		if v == nil {
			continue
		}
		if want, got, bad := mismatch(pkg, v); bad {
			f := r.found("supply.integrity-mismatch", pkg)
			f.Evidence = i18n.Tf("lock file: %s, registry: %s", short(got), short(want))
			r.add(f)
		}
		r.provenance(pkg, v)
	}
	if len(fresh) > 0 {
		var key []string
		for _, p := range fresh {
			key = append(key, p.ID())
		}
		r.add(r.group("supply.fresh-release", freshAt, fresh, key...))
	}
	r.similar()
	r.scripts()
	r.cooldown()
	for _, m := range r.Project.Manifests {
		if m.Go == nil {
			continue
		}
		for _, rep := range m.Go.Replaces {
			if gomod.IsLocal(&rep) || rep.New == rep.Old {
				continue
			}
			f := scanner.NewFinding(rule("supply.replaced-module"), scanner.Place{File: m.Path, Line: rep.Line}, "Go", rep.Old, rep.New)
			f.Title += ": " + scanner.Clean(rep.Old)
			f.Evidence = i18n.Tf("%s is built instead", scanner.Clean(rep.New+" "+rep.NewVersion))
			f.Package = &scanner.PackageRef{Ecosystem: "Go", Name: rep.Old, Version: rep.OldVersion, Direct: true, Scope: "production", PURL: PURL(inventory.Go, rep.Old, rep.OldVersion)}
			r.add(f)
		}
	}
}

func age(d time.Duration) string {
	if h := int(d.Hours()); h < 48 {
		return i18n.Tf("%d hours old", max(h, 0))
	}
	return i18n.Tf("%d days old", int(d.Hours()/24))
}

// hosts counts where each lock file fetches its packages, to find the ones
// that stand out.
func (r *run) hosts() map[*inventory.Lockfile]map[string]int {
	out := map[*inventory.Lockfile]map[string]int{}
	for _, l := range r.Project.Locks {
		n := map[string]int{}
		for _, pkg := range l.Packages {
			if u, err := url.Parse(pkg.Resolved); err == nil && u.Host != "" {
				n[u.Host]++
			}
		}
		out[l] = n
	}
	return out
}

// source checks where a package comes from.
func (r *run) source(pkg *inventory.Package, hosts map[*inventory.Lockfile]map[string]int) {
	if pkg.Source == inventory.FromGit || pkg.Source == inventory.FromURL && strings.Contains(pkg.Resolved, "github.com/") {
		f := r.found("supply.git-dependency", pkg)
		f.Evidence = scanner.Clean(pkg.Resolved)
		r.add(f)
		return
	}
	u, err := url.Parse(pkg.Resolved)
	if err != nil || u.Host == "" || pkg.Source == inventory.FromPath || pkg.Source == inventory.FromProject {
		return
	}
	s := r.settings(pkg.Lock)
	total, here := 0, hosts[pkg.Lock][u.Host]
	for _, n := range hosts[pkg.Lock] {
		total += n
	}
	expected := npm.DefaultRegistry(pkg.Resolved) || s != nil && (sameHost(s.Registry, u.Host) || slices.ContainsFunc(values(s.Scopes), func(v string) bool { return sameHost(v, u.Host) })) ||
		here*2 > total // most packages come from there: it is the project's own registry
	f := r.found("supply.untrusted-source", pkg)
	switch {
	case !expected:
		f.Evidence = i18n.Tf("fetched from %s", scanner.Clean(u.Scheme+"://"+u.Host+u.Path))
		if pkg.Source == inventory.FromRegistry {
			// It has the form registries use: perhaps a private registry
			// that is only set up on the developers' computers.
			f.Confidence = scanner.ConfidenceLikely
		}
	case pkg.Source == inventory.FromRegistry && otherPackage(u.Path, pkg.Name):
		f.Evidence = i18n.Tf("the address is the one of another package: %s", scanner.Clean(u.Path))
	case u.Scheme == "http" && pkg.Integrity == "":
		f.Evidence = i18n.Tf("fetched without encryption and without a checksum: %s", scanner.Clean(pkg.Resolved))
	default:
		return
	}
	r.add(f)
}

func values(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func sameHost(raw, host string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && u.Host == host
}

// otherPackage reports whether a registry address like /name/-/name-1.0.tgz
// belongs to a package of another name.
func otherPackage(p, name string) bool {
	before, _, ok := strings.Cut(p, "/-/")
	if !ok {
		return false
	}
	if q, err := url.PathUnescape(before); err == nil {
		before = q
	}
	return !strings.HasSuffix(strings.ToLower(before), "/"+strings.ToLower(name))
}

func (r *run) settings(l *inventory.Lockfile) *inventory.Settings {
	for _, m := range r.Project.Manifests {
		if m.Lock == l && l != nil {
			return m.Settings
		}
	}
	return nil
}

// mismatch compares the checksums that both sides know.
func mismatch(pkg *inventory.Package, v *registry.NPMVersion) (want, got string, bad bool) {
	if !npm.DefaultRegistry(pkg.Resolved) {
		return "", "", false
	}
	registrySums := map[string]string{}
	for _, s := range strings.Fields(v.Integrity) {
		algo, sum, _ := strings.Cut(s, "-")
		registrySums[algo] = sum
	}
	compared := false
	for _, s := range strings.Fields(pkg.Integrity) {
		algo, sum, ok := strings.Cut(s, "-")
		theirs := registrySums[algo]
		if !ok || theirs == "" {
			continue
		}
		sum, _, _ = strings.Cut(sum, "?") // options of subresource integrity
		if sum == theirs {
			return "", "", false
		}
		compared, want, got = true, algo+"-"+theirs, s
	}
	return want, got, compared
}

func short(s string) string {
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}

// provenance: the releases before were published by a CI job, this one not.
func (r *run) provenance(pkg *inventory.Package, v *registry.NPMVersion) {
	if v.Provenance {
		return
	}
	before := r.Facts.Before[pkg.ID()]
	if len(before) < 2 || slices.ContainsFunc(before, func(b *registry.NPMVersion) bool { return !b.Provenance }) {
		return
	}
	f := r.found("supply.provenance-lost", pkg)
	f.Confidence = scanner.ConfidenceLikely
	at := r.Facts.Infos[facts.Key(pkg)].Published
	f.Evidence = i18n.Tf("%s has proof of origin, %s of %s has none", before[0].Version, pkg.Version, at.Format("2006-01-02"))
	if now := r.Options.Now.Sub(at); now > 30*24*time.Hour {
		// An attack is usually found within days.
		adjust(&f, -1, i18n.Tf("it has been out for %d days without a warning", int(now.Hours()/24)))
	}
	r.add(f)
}

func (r *run) similar() {
	for _, m := range r.Project.Manifests {
		for _, d := range m.Deps {
			s, ok := r.Facts.Similar[d.Real]
			if !ok || m.Ecosystem != inventory.NPM || s.Own >= 5000 || s.Other < 100000 {
				continue
			}
			f := r.declared("supply.similar-name", m, d)
			f.Confidence = scanner.ConfidenceReview
			f.Evidence = i18n.Tf("%d downloads a week; %s has %d", s.Own, s.Name, s.Other)
			r.add(f)
		}
	}
}

// scripts lists packages that run code during the install. Only what the
// package manager would really run counts.
func (r *run) scripts() {
	for _, l := range r.Project.Locks {
		if len(l.Packages) == 0 || l.Packages[0].Ecosystem != inventory.NPM {
			continue
		}
		m := r.lockOwner(l)
		var allowed map[string]bool
		blocks := false
		switch Manager(m) {
		case "pnpm":
			blocks = true
		case "bun":
			blocks = true
		case "yarn":
			blocks = berry(m)
		}
		if m != nil {
			if m.Settings != nil {
				allowed = m.Settings.AllowsScripts
			}
			if m.NPM != nil && len(m.NPM.AllowScripts) > 0 {
				allowed, blocks = m.NPM.AllowScripts, true
			}
		}
		var list []scanner.PackageRef
		for _, pkg := range r.packages() {
			if pkg.Lock != l || blocks && !allowed[pkg.Name] && !allowed[pkg.ID()] {
				continue
			}
			v := r.Facts.NPM[pkg.ID()]
			if pkg.Scripts != inventory.Yes && (v == nil || v.InstallCode == "") {
				continue
			}
			list = append(list, r.ref(pkg))
		}
		if len(list) == 0 || blocks {
			continue // somebody has allowed these on purpose
		}
		f := r.group("supply.install-scripts", scanner.Place{File: l.Path}, list, l.Path)
		if Manager(m) == "npm" {
			f.Remediation = i18n.T("npm 12 blocks install scripts until the project allows them. Update npm, look at the list with npm install-scripts ls, and allow only what needs it with npm install-scripts approve.")
		}
		r.add(f)
	}
}

func (r *run) lockOwner(l *inventory.Lockfile) *inventory.Manifest {
	var best *inventory.Manifest
	for _, m := range r.Project.Manifests {
		if m.Lock == l && (best == nil || len(m.Dir) < len(best.Dir)) {
			best = m
		}
	}
	return best
}

// cooldown: Yarn's current versions and pnpm 11 wait by themselves.
func (r *run) cooldown() {
	for _, m := range r.Project.Manifests {
		if m.Ecosystem != inventory.NPM || m.Parent != nil || len(m.Deps) == 0 || m.Settings != nil && m.Settings.Cooldown != "" || berry(m) {
			continue
		}
		line, file := "", ""
		switch Manager(m) {
		case "npm":
			file, line = ".npmrc", "min-release-age=3"
		case "pnpm":
			if newPnpm(m) {
				continue
			}
			file, line = "pnpm-workspace.yaml", "minimumReleaseAge: 4320"
		case "bun":
			file, line = "bunfig.toml", "[install] minimumReleaseAge = 259200"
		default:
			continue // Yarn 1 has no such setting
		}
		f := scanner.NewFinding(rule("supply.no-cooldown"), scanner.Place{File: m.Path}, m.Dir)
		f.Evidence = i18n.Tf("%s has no minimum release age", Manager(m))
		f.Remediation = i18n.Tf("Write this into %s: %s", file, line)
		r.add(f)
	}
}

func newPnpm(m *inventory.Manifest) bool {
	for x := m; x != nil; x = x.Parent {
		if x.NPM == nil {
			continue
		}
		if name, version, _ := strings.Cut(x.NPM.PackageManager, "@"); name == "pnpm" {
			version, _, _ = strings.Cut(version, "+")
			v, ok := semver.Parse(version)
			return ok && v.Major >= 11
		}
	}
	return false
}
