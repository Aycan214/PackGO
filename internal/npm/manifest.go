// Package npm reads package.json and the lock files of npm, Yarn, pnpm and
// Bun. It only reads files: no package manager is ever started.
package npm

import (
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsontree"
)

// ParseManifest reads a package.json. dir is its folder relative to the
// project root ("" for the root itself).
func ParseManifest(data []byte, file, dir string) *inventory.Manifest {
	m := &inventory.Manifest{Ecosystem: inventory.NPM, Path: file, Dir: dir, NPM: &inventory.NPMManifest{}}
	root, err := jsontree.Parse(data)
	if err != nil {
		m.Problem = err.Error()
		return m
	}
	if !root.IsObject() {
		m.Problem = "line 1: a package.json holds one object"
		return m
	}
	m.Name = root.Get("name").Text()
	m.Version = root.Get("version").Text()
	m.Private = root.Get("private").IsTrue()
	n := m.NPM
	if x := root.Get("exports"); x != nil {
		n.Closed = true
		for _, e := range x.Entries() {
			n.Closed = n.Closed && !strings.Contains(e.Key, "*")
		}
		x.Walk(func(s string, _ int, _ bool) { n.Closed = n.Closed && !strings.Contains(s, "*") })
	}
	n.PackageManager = root.Get("packageManager").Text()
	for _, key := range []string{"main", "module", "exports", "bin", "types", "typings", "browser", "files", "unpkg", "publishConfig"} {
		if root.Get(key) != nil && !m.Private {
			n.PublishesCode = m.Name != "" && m.Version != ""
		}
	}
	switch bin := root.Get("bin"); {
	case bin.Text() != "":
		n.Bin = []string{path.Base(m.Name)}
	default:
		for _, e := range bin.Entries() {
			n.Bin = append(n.Bin, e.Key)
		}
	}
	ws := root.Get("workspaces")
	if ws.IsObject() {
		ws = ws.Get("packages")
	}
	n.Workspaces = ws.Strings()
	for _, e := range root.Get("scripts").Entries() {
		n.Scripts = append(n.Scripts, inventory.Script{Name: e.Key, Command: e.Value.Text(), Line: e.Line})
	}
	for _, e := range root.Get("imports").Entries() {
		n.Imports = append(n.Imports, e.Key)
	}
	for _, e := range root.Get("allowScripts").Entries() {
		if n.AllowScripts == nil {
			n.AllowScripts = map[string]bool{}
		}
		n.AllowScripts[e.Key] = !(e.Value.Kind == jsontree.Bool && !e.Value.True)
	}
	for _, key := range []string{"bundledDependencies", "bundleDependencies"} {
		n.Bundled = append(n.Bundled, root.Get(key).Strings()...)
	}

	for _, o := range []*jsontree.Node{root.Get("resolutions"), root.Get("overrides"), root.Get("pnpm").Get("overrides")} {
		addOverrides(n, o)
	}

	byName := map[string]*inventory.Dependency{}
	for _, g := range []inventory.Group{inventory.Prod, inventory.Optional, inventory.Dev, inventory.Peer} {
		for _, e := range root.Get(string(g)).Entries() {
			if e.Value.Kind != jsontree.String || strings.HasPrefix(e.Value.Str, "runtime:") {
				continue // pnpm installs Node.js, Deno and Bun that way; they aren't packages
			}
			if d := byName[e.Key]; d != nil {
				if d.Group == inventory.Prod && g == inventory.Optional {
					// npm: an entry in optionalDependencies replaces the one
					// in dependencies.
					d.Group, d.Line = g, e.Line
					setRange(d, e.Value.Str)
				}
				if d.Group != g {
					d.Also = append(d.Also, g)
				}
				continue
			}
			d := &inventory.Dependency{Name: e.Key, Group: g, Line: e.Line}
			setRange(d, e.Value.Str)
			byName[e.Key] = d
			m.Deps = append(m.Deps, d)
		}
	}
	// Everything else may name a package: "jest", "eslintConfig", "babel"…
	known := []string{"name", "version", "description", "keywords", "homepage", "bugs", "license", "author", "contributors", "funding", "repository", "scripts", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "bundledDependencies", "bundleDependencies", "overrides", "resolutions", "packageManager", "engines", "workspaces", "allowScripts", "pnpm", "trustedDependencies", "devEngines"}
	for _, e := range root.Entries() {
		if slices.Contains(known, e.Key) {
			continue
		}
		e.Value.Walk(func(s string, line int, _ bool) {
			n.Extra = append(n.Extra, inventory.Mention{Text: s, Line: line, Under: e.Key})
		})
	}
	return m
}

// addOverrides reads "resolutions" and "overrides". Keys can name a parent
// too ("a/b", "**/b", "a>b") and npm nests them; what counts is the package
// whose version is forced.
func addOverrides(m *inventory.NPMManifest, n *jsontree.Node) {
	for _, e := range n.Entries() {
		key := e.Key
		if i := strings.LastIndexByte(key, '>'); i > 0 && key[i-1] != '@' {
			key = key[i+1:]
		}
		name, _ := splitID(strings.TrimSpace(key))
		parts := strings.Split(name, "/")
		if k := len(parts); k >= 2 && strings.HasPrefix(parts[k-2], "@") {
			name = parts[k-2] + "/" + parts[k-1]
		} else {
			name = parts[k-1]
		}
		if e.Value.IsObject() {
			if self := e.Value.Get("."); self != nil {
				m.Overrides = append(m.Overrides, inventory.Override{Name: name, Range: self.Text(), Line: e.Line})
			}
			addOverrides(m, e.Value)
		} else if name != "." && name != "" {
			m.Overrides = append(m.Overrides, inventory.Override{Name: name, Range: e.Value.Text(), Line: e.Line})
		}
	}
}

// setRange stores a version range and what kind of source it names.
func setRange(d *inventory.Dependency, rng string) {
	d.Range = strings.TrimSpace(rng)
	d.Real, d.Source = Classify(d.Name, d.Range)
}

// Classify tells where a range such as "^1.0.0", "npm:other@2" or
// "github:user/repo" takes a package from, and the package's real name.
func Classify(name, rng string) (real string, src inventory.Source) {
	lower := strings.ToLower(rng)
	has := func(prefixes ...string) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(lower, p) })
	}
	switch {
	case has("workspace:"):
		return name, inventory.FromProject
	case has("npm:"):
		if alias, _ := splitID(rng[len("npm:"):]); alias != "" && !startsLikeRange(alias) {
			return alias, inventory.FromRegistry
		}
		return name, inventory.FromRegistry
	case has("patch:"):
		// Yarn: "patch:name@npm%3A1.2.3#~/.yarn/patches/x.patch".
		id, _, _ := strings.Cut(rng[len("patch:"):], "#")
		if _, inner := splitID(id); inner != "" {
			if inner, err := url.PathUnescape(inner); err == nil && strings.HasPrefix(inner, "npm:") {
				return Classify(name, inner)
			}
		}
		return name, inventory.FromRegistry
	case has("file:", "link:", "portal:", "./", "../", "/", "~/", ".\\", "..\\") || rng == ".":
		return name, inventory.FromPath
	case has("git+", "git:", "git@", "ssh:", "github:", "gitlab:", "bitbucket:", "gist:"):
		return name, inventory.FromGit
	case has("http://", "https://"):
		if u, err := url.Parse(rng); err == nil {
			if strings.HasSuffix(u.Path, ".git") || (isGitHost(u.Host) && strings.Count(strings.Trim(u.Path, "/"), "/") == 1) {
				return name, inventory.FromGit
			}
		}
		return name, inventory.FromURL
	case strings.Count(rng, "/") == 1 && !strings.ContainsAny(rng, " :@<>") && !strings.HasPrefix(rng, "/"):
		return name, inventory.FromGit // user/repo is GitHub
	}
	return name, inventory.FromRegistry
}

func startsLikeRange(s string) bool {
	return s == "" || strings.ContainsAny(s[:1], "0123456789^~<>=*") || s == "x"
}

func isGitHost(host string) bool {
	return host == "github.com" || host == "gitlab.com" || host == "bitbucket.org"
}

// splitID splits "name@1.0.0" and "@scope/name@1.0.0" at the version.
func splitID(id string) (name, version string) {
	if len(id) == 0 {
		return "", ""
	}
	if i := strings.IndexByte(id[1:], '@'); i >= 0 {
		return id[:i+1], id[i+2:]
	}
	return id, ""
}

// sourceOf classifies the address a lock file resolved a package to.
func sourceOf(resolved string) inventory.Source {
	l := strings.ToLower(resolved)
	switch {
	case l == "":
		return inventory.FromRegistry
	case strings.HasPrefix(l, "file:"), strings.HasPrefix(l, "link:"):
		return inventory.FromPath
	case strings.HasPrefix(l, "git"), strings.HasPrefix(l, "ssh:"),
		strings.HasPrefix(l, "https://codeload.github.com/"), strings.HasPrefix(l, "https://github.com/") && !strings.Contains(l, "/releases/"),
		strings.HasPrefix(l, "https://gitlab.com/"), strings.HasPrefix(l, "https://bitbucket.org/"):
		return inventory.FromGit
	case strings.HasPrefix(l, "http://"), strings.HasPrefix(l, "https://"):
		if registryTarball(resolved) {
			return inventory.FromRegistry
		}
		return inventory.FromURL
	}
	return inventory.FromRegistry
}

// registryTarball reports whether an address has the form registries use:
// https://host/name/-/name-1.0.0.tgz. Private registries use it too, some
// with a prefix, and GitHub Packages and GitLab have their own forms.
func registryTarball(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.Contains(u.Path, "/-/") || strings.HasPrefix(u.Path, "/download/") || strings.Contains(u.Path, "/npm/")
}

// tarballName is the package that an address of the public registry holds,
// "" if it is another address.
func tarballName(resolved string) string {
	u, err := url.Parse(resolved)
	if err != nil || resolved == "" || !DefaultRegistry(resolved) {
		return ""
	}
	name, _, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/-/")
	if !ok {
		return ""
	}
	return name
}

// DefaultRegistry reports whether an address belongs to the public npm
// registry or its Yarn mirror. An empty address means the default.
func DefaultRegistry(resolved string) bool {
	if resolved == "" {
		return true
	}
	u, err := url.Parse(resolved)
	return err == nil && (u.Host == "registry.npmjs.org" || u.Host == "registry.yarnpkg.com" || u.Host == "registry.npmjs.com")
}
