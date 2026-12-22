package npm

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsontree"
)

// LockNames are the lock files PackGO reads, in the order in which one wins
// when a folder has several.
var LockNames = []string{"npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}

// ParseLock reads a lock file. manifests are those that belong to it; their
// dependencies get their Package set.
func ParseLock(data []byte, file string, manifests []*inventory.Manifest) *inventory.Lockfile {
	l := &inventory.Lockfile{Path: file, Kind: path.Base(file), Importers: map[string]map[string]inventory.Resolution{}}
	if len(data) > 0 && hasConflict(data) {
		l.Problem = "it still has Git merge conflict markers (<<<<<<<)"
		l.Fix = "Resolve the conflict, then run your package manager's install command so it rewrites the file."
		return l
	}
	b := &builder{lock: l, byID: map[string]*inventory.Package{}, manifests: manifests}
	if file, ok := installedNotes[path.Base(file)]; ok {
		l.Kind, l.Stand = file, inventory.Installed
	}
	var err error
	switch l.Kind {
	case "package-lock.json", "npm-shrinkwrap.json":
		err = b.packageLock(data)
	case "yarn.lock":
		err = b.yarn(data, manifests)
	case "pnpm-lock.yaml":
		err = b.pnpm(data)
	case "bun.lock":
		err = b.bun(data)
	case "bun.lockb":
		l.Problem = "Bun's old binary format can't be read without running Bun"
		l.Fix = "Run bun install --save-text-lockfile and commit bun.lock (the default since Bun 1.2)."
		return l
	default:
		err = fmt.Errorf("unknown lock file %q", l.Kind)
	}
	if err != nil {
		l.Problem = err.Error()
		if l.Fix == "" {
			l.Fix = "Run your package manager's install command so it writes the file again."
		}
		l.Packages = nil
		return l
	}
	if n := len(b.odd); n > 0 {
		// One entry that PackGO doesn't understand is no reason to look away
		// from all the others.
		l.Problem = b.odd[0].Error()
		l.Fix = "Run your package manager's install command so it writes the file again."
		if n > 1 {
			l.Problem += fmt.Sprintf(" and %d more", n-1)
		}
	}
	l.Packages = b.list
	Connect(l, manifests)
	return l
}

// InstalledNotes are the files in which npm and pnpm note what they put into
// node_modules.
var InstalledNotes = []string{"node_modules/.package-lock.json", "node_modules/.pnpm/lock.yaml"}

var installedNotes = map[string]string{".package-lock.json": "package-lock.json", "lock.yaml": "pnpm-lock.yaml"}

func hasConflict(data []byte) bool {
	s := string(data)
	return strings.HasPrefix(s, "<<<<<<< ") || strings.Contains(s, "\n<<<<<<< ")
}

// builder collects the distinct versions of a lock file.
type builder struct {
	lock *inventory.Lockfile
	byID map[string]*inventory.Package
	list []*inventory.Package
	odd  []error // entries that could not be read

	manifests []*inventory.Manifest
}

// add stores a package, or returns the one already there: a lock file can
// install the same version in several folders.
func (b *builder) add(p *inventory.Package) *inventory.Package {
	p.Ecosystem, p.Lock = inventory.NPM, b.lock
	id := p.ID()
	if p.Source != inventory.FromRegistry {
		id += " " + p.Resolved
	}
	if old := b.byID[id]; old != nil {
		old.Bundled = old.Bundled && p.Bundled
		return old
	}
	b.byID[id] = p
	b.list = append(b.list, p)
	return p
}

func addEdge(p *inventory.Package, e inventory.Edge) {
	if !slices.ContainsFunc(p.Edges, func(o inventory.Edge) bool { return o.Name == e.Name && o.To == e.To }) {
		p.Edges = append(p.Edges, e)
	}
}

// Connect ties the manifests to the locked versions and works out which
// packages only development needs.
func Connect(l *inventory.Lockfile, manifests []*inventory.Manifest) {
	prod, all := map[*inventory.Package]bool{}, map[*inventory.Package]bool{}
	required := map[*inventory.Package]bool{}
	var walk func(p *inventory.Package, seen map[*inventory.Package]bool, optional bool)
	walk = func(p *inventory.Package, seen map[*inventory.Package]bool, optional bool) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		for _, e := range p.Edges {
			if e.Optional && !optional {
				continue
			}
			walk(e.To, seen, optional)
		}
	}
	for _, m := range manifests {
		imp := l.Importers[m.Dir]
		for _, d := range m.Deps {
			r, ok := imp[d.Name]
			if !ok {
				continue
			}
			d.Package = r.Package
			if d.Source == inventory.FromRegistry && r.Package == nil && r.Version != "" {
				d.Source = inventory.FromProject // npm links a workspace by name
			}
			if d.Group != inventory.Dev {
				walk(d.Package, prod, true)
			}
			if d.Group != inventory.Optional {
				walk(d.Package, required, false)
			}
			walk(d.Package, all, true)
		}
	}
	for _, p := range l.Packages {
		p.Dev = all[p] && !prod[p]
		p.OptionalOnly = all[p] && !required[p]
	}
}

func scripts(n *jsontree.Node) inventory.Tri {
	if n.IsTrue() {
		return inventory.Yes
	}
	return inventory.No
}

// packageLock reads package-lock.json, versions 1 to 3.
func (b *builder) packageLock(data []byte) error {
	root, err := jsontree.Parse(data)
	if err != nil {
		return err
	}
	if v := root.Get("lockfileVersion"); v != nil {
		b.lock.Format = v.Str
	} else {
		b.lock.Format = "1"
	}
	if pkgs := root.Get("packages"); pkgs.IsObject() {
		return b.packageLock3(pkgs)
	}
	if !root.Get("dependencies").IsObject() && root.Get("lockfileVersion") == nil {
		return fmt.Errorf("it has neither \"packages\" nor \"dependencies\"")
	}
	b.packageLock1(root)
	return nil
}

func (b *builder) packageLock3(pkgs *jsontree.Node) error {
	type entry struct {
		pkg    *inventory.Package
		node   *jsontree.Node
		link   string // target folder of a link
		folder bool   // one of the project's own packages
	}
	at := make(map[string]*entry, len(pkgs.Members))
	for _, m := range pkgs.Members {
		n, key := m.Value, m.Key
		e := &entry{node: n}
		at[key] = e
		i := strings.LastIndex(key, "node_modules/")
		switch {
		case n.Get("link").IsTrue():
			e.link = n.Get("resolved").Text()
			continue
		case i < 0:
			e.folder = true
			continue
		}
		name := key[i+len("node_modules/"):]
		if real := n.Get("name").Text(); real != "" {
			name = real
		}
		version := n.Get("version").Text()
		if name == "" || version == "" {
			// npm leaves out the version of some optional peers it did not
			// install.
			continue
		}
		p := &inventory.Package{Name: name, Version: version, Resolved: n.Get("resolved").Text(), Integrity: n.Get("integrity").Text(),
			Line: m.Line, Key: key, Scripts: scripts(n.Get("hasInstallScript")), Deprecated: n.Get("deprecated").Text(), License: licenseText(n.Get("license")), Bundled: n.Get("inBundle").IsTrue()}
		p.Source = sourceOf(p.Resolved)
		p.Bin = binNames(n.Get("bin"), name)
		p.Peers, p.OptionalPeers = peers(n)
		e.pkg = b.add(p)
	}
	// find follows Node's lookup: node_modules of the folder, then of every
	// folder above it.
	find := func(from, name string) *entry {
		for dir := from; ; dir = path.Dir(dir) {
			if dir == "." || dir == "/" {
				dir = ""
			}
			if path.Base(dir) != "node_modules" {
				if e := at[strings.TrimPrefix(dir+"/node_modules/"+name, "/")]; e != nil {
					return e
				}
			}
			if dir == "" {
				return nil
			}
		}
	}
	for _, m := range pkgs.Members {
		e := at[m.Key]
		if e.folder {
			imp := map[string]inventory.Resolution{}
			for _, g := range []string{"peerDependencies", "devDependencies", "optionalDependencies", "dependencies"} {
				for _, d := range e.node.Get(g).Entries() {
					r := inventory.Resolution{Range: d.Value.Text()}
					if t := find(m.Key, d.Key); t != nil {
						r.Package = t.pkg
						if t.link != "" {
							r.Version = "link:" + t.link
						}
					}
					imp[d.Key] = r
				}
			}
			b.lock.Importers[m.Key] = imp
			continue
		}
		if e.pkg == nil {
			continue
		}
		edges := func(group string, optional bool) {
			for _, d := range e.node.Get(group).Entries() {
				t := find(m.Key, d.Key)
				ed := inventory.Edge{Name: d.Key, Range: d.Value.Text(), Optional: optional}
				if t != nil {
					ed.To = t.pkg
				}
				if t != nil || group != "peerDependencies" {
					addEdge(e.pkg, ed)
				}
			}
		}
		edges("dependencies", false)
		edges("optionalDependencies", true)
		edges("peerDependencies", false)
	}
	if b.lock.Stand == inventory.Installed { // npm's note leaves out the project itself
		for _, m := range b.manifests {
			if b.lock.Importers[m.Dir] != nil {
				continue
			}
			imp := map[string]inventory.Resolution{}
			for _, d := range m.Deps {
				if t := find(m.Dir, d.Name); t != nil {
					r := inventory.Resolution{Range: d.Range, Package: t.pkg}
					if t.link != "" {
						r.Version = "link:" + t.link
					}
					imp[d.Name] = r
				}
			}
			b.lock.Importers[m.Dir] = imp
		}
	}
	return nil
}

func (b *builder) packageLock1(root *jsontree.Node) {
	type scope struct {
		up   *scope
		pkgs map[string]*inventory.Package
	}
	type todo struct {
		pkg   *inventory.Package
		node  *jsontree.Node
		scope *scope
	}
	var list []todo
	var read func(deps *jsontree.Node, up *scope) *scope
	read = func(deps *jsontree.Node, up *scope) *scope {
		s := &scope{up: up, pkgs: map[string]*inventory.Package{}}
		type nested struct {
			node *jsontree.Node
			pkg  *inventory.Package
		}
		var below []nested
		for _, m := range deps.Entries() {
			n, name, version := m.Value, m.Key, m.Value.Get("version").Text()
			p := &inventory.Package{Name: name, Version: version, Resolved: n.Get("resolved").Text(), Integrity: n.Get("integrity").Text(), Line: m.Line, Key: name, Bundled: n.Get("bundled").IsTrue(), Source: inventory.FromRegistry}
			if real, ok := strings.CutPrefix(version, "npm:"); ok {
				p.Name, p.Version = splitID(real)
			} else if src := sourceOf(version); src != inventory.FromRegistry || strings.Contains(version, "://") {
				p.Source, p.Resolved = src, version
			} else if p.Resolved != "" {
				p.Source = sourceOf(p.Resolved)
			}
			if p.Name == "" || p.Version == "" || p.Source == inventory.FromPath {
				continue
			}
			p = b.add(p)
			s.pkgs[name] = p
			below = append(below, nested{n, p})
		}
		for _, n := range below {
			inner := s
			if d := n.node.Get("dependencies"); len(d.Entries()) > 0 {
				inner = read(d, s)
			}
			list = append(list, todo{n.pkg, n.node, inner})
		}
		return s
	}
	top := read(root.Get("dependencies"), nil)
	find := func(s *scope, name string) *inventory.Package {
		for ; s != nil; s = s.up {
			if p := s.pkgs[name]; p != nil {
				return p
			}
		}
		return nil
	}
	for _, t := range list {
		for _, d := range t.node.Get("requires").Entries() {
			addEdge(t.pkg, inventory.Edge{Name: d.Key, Range: d.Value.Text(), To: find(t.scope, d.Key)})
		}
	}
	imp := map[string]inventory.Resolution{}
	for name, p := range top.pkgs {
		imp[name] = inventory.Resolution{Package: p} // version 1 doesn't store the ranges
	}
	b.lock.Importers[""] = imp
}

func licenseText(n *jsontree.Node) string {
	switch {
	case n == nil:
		return ""
	case n.Kind == jsontree.String:
		return n.Str
	case n.IsObject():
		return n.Get("type").Text()
	}
	var out []string
	for _, i := range n.List() {
		if t := licenseText(i); t != "" {
			out = append(out, t)
		}
	}
	if len(out) > 1 {
		return "(" + strings.Join(out, " OR ") + ")"
	}
	return strings.Join(out, "")
}

func binNames(n *jsontree.Node, name string) []string {
	if n.Text() != "" {
		return []string{path.Base(name)}
	}
	var out []string
	for _, e := range n.Entries() {
		out = append(out, e.Key)
	}
	return out
}

func peers(n *jsontree.Node) (required, optional []string) {
	meta := n.Get("peerDependenciesMeta")
	for _, e := range n.Get("peerDependencies").Entries() {
		if meta.Get(e.Key).Get("optional").IsTrue() {
			optional = append(optional, e.Key)
		} else {
			required = append(required, e.Key)
		}
	}
	return required, optional
}
