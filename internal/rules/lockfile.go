package rules

import (
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
)

func (r *run) lockfiles() {
	out := map[*inventory.Lockfile][]scanner.PackageRef{}
	for _, m := range r.Project.Manifests {
		if m.Problem != "" {
			continue
		}
		if len(m.OtherLocks) > 0 && m.Lock != nil {
			f := scanner.NewFinding(rule("lockfile.several"), scanner.Place{File: m.Path}, m.Dir)
			f.Evidence = i18n.Tf("PackGO reads %s; there is also %s", m.Lock.Path, strings.Join(m.OtherLocks, ", "))
			r.add(f)
		}
		if m.Lock == nil && m.Parent == nil {
			r.noLock(m)
		}
		if m.Lock != nil && m.Lock.Problem == "" {
			out[m.Lock] = append(out[m.Lock], r.unsynced(m)...)
		}
		if m.Ecosystem == inventory.NPM {
			r.loose(m)
		}
	}
	for _, l := range r.Project.Locks {
		list := out[l]
		if len(list) == 0 {
			continue
		}
		m := r.lockOwner(l)
		f := r.group("lockfile.out-of-sync", scanner.Place{File: l.Path}, list, l.Path)
		f.Fix = fixCommand(false, "%s", Relock(m))
		r.add(f)
	}
}

// Relock is the command that brings a lock file in line with its manifest.
func Relock(m *inventory.Manifest) string {
	return in(m, map[string]string{"npm": "npm install", "yarn": "yarn install", "pnpm": "pnpm install", "bun": "bun install", "go": "go mod tidy"}[Manager(m)])
}

func (r *run) noLock(m *inventory.Manifest) {
	var list []string
	for _, d := range m.Deps {
		if d.Source == inventory.FromRegistry && d.Group != inventory.Peer {
			list = append(list, d.Name)
		}
	}
	if len(list) == 0 {
		return
	}
	f := scanner.NewFinding(rule("lockfile.missing"), scanner.Place{File: m.Path}, m.Dir)
	f.Evidence = i18n.Tf("%s declares %d package(s)", m.Path, len(list))
	if m.Ecosystem == inventory.Go {
		f.Evidence = i18n.T("go.sum is missing, so nobody checks that the modules are the same everywhere")
		f.Fix = fixCommand(false, "go mod tidy")
	} else {
		f.Fix = fixCommand(false, "%s", in(m, map[string]string{"npm": "npm install --package-lock-only", "yarn": "yarn install", "pnpm": "pnpm install --lockfile-only", "bun": "bun install"}[Manager(m)]))
		if m.NPM != nil && m.NPM.PublishesCode {
			adjust(&f, -1, i18n.T("it is a library, and many authors leave the lock file out on purpose to test with the newest versions"))
		}
	}
	r.add(f)
}

// unsynced lists what a manifest declares and its lock file doesn't give.
func (r *run) unsynced(m *inventory.Manifest) []scanner.PackageRef {
	var out []scanner.PackageRef
	if m.Ecosystem == inventory.Go {
		if m.Go.Vendored {
			return nil
		}
		for _, d := range m.Deps {
			if d.Group == inventory.Prod && d.Package != nil && d.Package.Integrity == "" && r.Go[m] != nil && len(r.Go[m].Uses[d.Name].Code) > 0 {
				out = append(out, scanner.PackageRef{Ecosystem: "Go", Name: d.Name, Version: d.Range, Direct: true, Detail: i18n.T("no checksum in go.sum")})
			}
		}
		return out
	}
	// The lock file names folders relative to its own.
	at := strings.TrimSuffix(strings.TrimSuffix(m.Lock.Path, m.Lock.Kind), "/")
	imp := m.Lock.Importers[strings.TrimPrefix(strings.TrimPrefix(m.Dir, at), "/")]
	for _, d := range m.Deps {
		if d.Group == inventory.Peer || d.Source != inventory.FromRegistry || d.Range == "" {
			continue
		}
		ref := scanner.PackageRef{Ecosystem: string(m.Ecosystem), Name: scanner.Clean(d.Name), Direct: true, Scope: scopeOf(d.Group)}
		res, ok := imp[d.Name]
		if !ok || res.Package == nil && res.Version == "" {
			ref.Detail = i18n.Tf("%s asks for it, the lock file doesn't have it", m.Path)
			out = append(out, ref)
			continue
		}
		if res.Package == nil || res.Range == d.Range || overridden(m, d.Real) || strings.HasPrefix(d.Range, "catalog:") {
			continue
		}
		_, rng := splitAlias(d.Range)
		if fits, valid := semver.Satisfies(res.Package.Version, rng); valid && !fits {
			ref.Version = scanner.Clean(res.Package.Version)
			ref.Detail = i18n.Tf("%s asks for %s", m.Path, scanner.Clean(rng))
			out = append(out, ref)
		}
	}
	return out
}

func splitAlias(rng string) (name, version string) {
	if rest, ok := strings.CutPrefix(rng, "npm:"); ok {
		if i := strings.LastIndexByte(rest, '@'); i > 0 {
			return rest[:i], rest[i+1:]
		}
		return "", rest
	}
	return "", rng
}

func overridden(m *inventory.Manifest, name string) bool {
	for x := m; x != nil; x = x.Parent {
		if x.NPM != nil && slices.ContainsFunc(x.NPM.Overrides, func(o inventory.Override) bool { return o.Name == name || strings.HasPrefix(o.Name, name+"@") }) {
			return true
		}
	}
	return false
}

func (r *run) loose(m *inventory.Manifest) {
	var list []scanner.PackageRef
	at := scanner.Place{File: m.Path}
	for _, d := range m.Deps {
		if d.Group == inventory.Peer || d.Source != inventory.FromRegistry || r.Options.Production && d.Group == inventory.Dev {
			continue
		}
		_, rng := splitAlias(d.Range)
		x, ok := semver.ParseRange(rng)
		if strings.HasPrefix(d.Name, "@types/") {
			continue // "*" is the convention there: whatever version the project has
		}
		if tag := rng == "latest" || rng == "next"; !tag && (!ok || !x.Any()) {
			continue
		}
		if len(list) == 0 {
			at.Line = d.Line
		}
		if rng == "" {
			rng = `""`
		}
		list = append(list, scanner.PackageRef{Ecosystem: "npm", Name: scanner.Clean(d.Name), Direct: true, Scope: scopeOf(d.Group), Detail: scanner.Clean(rng)})
	}
	if len(list) > 0 {
		r.add(r.group("lockfile.loose-range", at, list, m.Dir))
	}
}
