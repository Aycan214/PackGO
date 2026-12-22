// Package inventory is what PackGO knows about a project before it asks
// anybody: its manifests, what they declare, and the exact versions the lock
// files install.
package inventory

import (
	"slices"
	"strings"
)

// Ecosystem is a package world, named as in the OSV database.
type Ecosystem string

const (
	NPM Ecosystem = "npm"
	Go  Ecosystem = "Go"
)

// Group is the list of a manifest a dependency stands in.
type Group string

const (
	Prod     Group = "dependencies"
	Dev      Group = "devDependencies"
	Optional Group = "optionalDependencies"
	Peer     Group = "peerDependencies"
	Indirect Group = "indirect" // go.mod: // indirect
	Tool     Group = "tool"     // go.mod: the module of a tool directive
)

// Source is where a package comes from.
type Source string

const (
	FromRegistry Source = "registry"
	FromGit      Source = "git"
	FromURL      Source = "url"
	FromPath     Source = "path"      // file:, link:, a replace with a folder
	FromProject  Source = "workspace" // another package of the same project
)

// Package is one version of a package that a lock file installs.
type Package struct {
	Ecosystem Ecosystem
	Name      string
	Version   string
	Source    Source
	// Resolved is the address the lock file names, if it names one.
	Resolved  string
	Integrity string
	// Dev: only reached through devDependencies.
	Dev, OptionalOnly, Bundled bool
	Scripts                    Tri // has install scripts
	Deprecated                 string
	License                    string
	Bin                        []string // names of its commands
	Peers                      []string
	OptionalPeers              []string
	Edges                      []Edge
	Lock                       *Lockfile
	Line                       int // in the lock file
	// Key is the package's own key in the lock file.
	Key string
}

// Tri is yes, no or unknown.
type Tri uint8

const (
	Unknown Tri = iota
	Yes
	No
)

// Edge is one dependency of a package.
type Edge struct {
	Name, Range string
	Optional    bool
	To          *Package // nil if the lock file has nothing for it
}

// ID is "name@version".
func (p *Package) ID() string { return p.Name + "@" + p.Version }

// Lockfile is a lock file and what it installs.
type Lockfile struct {
	Path string // relative to the project root, with slashes
	Kind string // "package-lock.json", "yarn.lock", …
	// Format is the lock file's own version: "3", "9.0", "berry 8".
	Format   string
	Packages []*Package
	// Problem says why it could not be read.
	Problem string
	// Fix says what to do about it.
	Fix string
	// Importers maps a manifest's folder ("" is the root) to the package each
	// declared name resolves to.
	Importers map[string]map[string]Resolution
	// Stand is set if the project has no lock file and something else stands
	// in for it.
	Stand Stand
	// Beside is the lock file whose gaps this one fills: it holds what the
	// manifests ask for and Beside doesn't have.
	Beside *Lockfile
}

// Serves reports whether a manifest gets packages from this lock file.
func (l *Lockfile) Serves(m *Manifest) bool {
	return m.Lock != nil && (m.Lock == l || m.Lock == l.Beside)
}

// Stand is what stands in for a lock file.
type Stand int

const (
	// Installed: what the package manager noted in node_modules.
	Installed Stand = iota + 1
	// WorkedOut: what an install would bring today.
	WorkedOut
)

// Locked reports whether the project has a lock file of its own.
func (m *Manifest) Locked() bool { return m.Lock != nil && m.Lock.Stand == 0 }

// Unlocked lists what a manifest asks the registry for without a version that
// is known.
func (m *Manifest) Unlocked() []*Dependency {
	var out []*Dependency
	for _, d := range m.Deps {
		if d.Package == nil && d.Source == FromRegistry && (d.Group != Peer || len(d.Also) > 0) {
			out = append(out, d)
		}
	}
	return out
}

// Resolution is what a declared dependency was locked to.
type Resolution struct {
	Range   string // the range the lock file was written for, if known
	Package *Package
	// Version is set without a Package for links to the project's own folders.
	Version string
}

// Dependency is one line of a manifest.
type Dependency struct {
	Name  string // the name it is imported by
	Range string
	Group Group
	Line  int
	// Real is the package's name in the registry; it differs from Name for an
	// alias such as "npm:other@1".
	Real    string
	Source  Source
	Package *Package // what the lock file installs, or nil
	// Also lists other groups that name the same package.
	Also []Group
}

// Manifest is one package.json or go.mod.
type Manifest struct {
	Ecosystem Ecosystem
	Path      string // relative to the project root, with slashes
	Dir       string // "" for the root
	Name      string
	Version   string
	Private   bool
	Deps      []*Dependency
	Lock      *Lockfile
	// Problem says why it could not be read.
	Problem string
	// Parent is the manifest of the workspace root, nil for a root.
	Parent *Manifest
	NPM    *NPMManifest
	Go     *GoManifest
	// OtherLocks are further lock files in the same folder, which PackGO
	// does not read because the package manager in use ignores them.
	OtherLocks []string
	// Settings of the package manager; members share those of their root.
	Settings *Settings
}

// Settings are the package manager settings that matter for safety, from
// .npmrc, .yarnrc.yml, pnpm-workspace.yaml and bunfig.toml.
type Settings struct {
	// Registry is the default registry's address, "" for the public one.
	Registry string
	// Scopes maps "@scope" to its registry.
	Scopes map[string]string
	// Cooldown says where a minimum release age is set, "" if nowhere.
	Cooldown string
	// AllowsScripts names the packages that may run install scripts.
	AllowsScripts map[string]bool
	// Catalogs maps "catalog:name" to ranges by package ("catalog:" is the
	// default one).
	Catalogs map[string]map[string]string
	// Members are the folders of a workspace, as patterns.
	Members []string
}

// PublicRegistry reports whether a package of this name comes from the
// public npm registry.
func (s *Settings) PublicRegistry(name string) bool {
	reg := ""
	if s != nil {
		reg = s.Registry
		if scope, _, ok := strings.Cut(name, "/"); ok && s.Scopes[scope] != "" {
			reg = s.Scopes[scope]
		}
	}
	reg = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(reg, "https://"), "http://"), "/")
	return reg == "" || reg == "registry.npmjs.org" || reg == "registry.yarnpkg.com"
}

// NPMManifest holds what only a package.json has.
type NPMManifest struct {
	Scripts []Script
	// PublishesCode: the package is made to be installed by others.
	PublishesCode bool
	// Closed: "exports" lists every file that others can import.
	Closed     bool
	Bin        []string
	Workspaces []string
	Imports    []string // the "#name" keys of "imports"
	// Extra are strings elsewhere in package.json: settings of tools such as
	// "jest" or "eslintConfig".
	Extra []Mention
	// AllowScripts is package.json's list of packages that may run scripts.
	AllowScripts   map[string]bool
	PackageManager string
	// Bundled names the dependencies packed into the published archive.
	Bundled []string
	// Overrides are the versions the project forces on packages, from
	// "overrides", "resolutions" and "pnpm.overrides".
	Overrides []Override
}

// Override forces the version of a package, wherever it is used.
type Override struct {
	Name, Range string
	Line        int
}

// Script is one entry of "scripts".
type Script struct {
	Name, Command string
	Line          int
}

// Mention is a string and the line it stands on.
type Mention struct {
	Text string
	Line int
	// Under is the top-level key it was found under.
	Under string
}

// GoManifest holds what only a go.mod has.
type GoManifest struct {
	GoVersion string
	GoLine    int
	Toolchain string
	Tools     []string // import paths
	Replaces  []Replace
	Excludes  int
	Vendored  bool
}

// Replace is a replace directive.
type Replace struct {
	Old, OldVersion, New, NewVersion string
	Line                             int
}

// Find returns the first declaration of a package, by the name it is
// imported by.
func (m *Manifest) Find(name string) *Dependency {
	for _, d := range m.Deps {
		if d.Name == name {
			return d
		}
	}
	return nil
}

// Label names the manifest in reports.
func (m *Manifest) Label() string { return m.Path }

// Project is everything found under one folder.
type Project struct {
	Root      string // absolute
	Manifests []*Manifest
	Locks     []*Lockfile
	// Skipped are manifests in folders that hold examples or test data.
	Skipped []string
	// Work lists the module paths of a go.work file, which use each other.
	Work []string
}

// Packages returns every distinct package version of an ecosystem, sorted.
// "" means all of them.
func (p *Project) Packages(eco Ecosystem) []*Package {
	var out []*Package
	for _, l := range p.Locks {
		for _, pkg := range l.Packages {
			if eco == "" || pkg.Ecosystem == eco {
				out = append(out, pkg)
			}
		}
	}
	slices.SortStableFunc(out, ComparePackages)
	return out
}

// ComparePackages orders packages by ecosystem, name and version.
func ComparePackages(a, b *Package) int {
	if c := strings.Compare(string(a.Ecosystem), string(b.Ecosystem)); c != 0 {
		return c
	}
	if c := strings.Compare(a.Name, b.Name); c != 0 {
		return c
	}
	return strings.Compare(a.Version, b.Version)
}
