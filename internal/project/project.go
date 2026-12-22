// Package project finds the manifests and lock files of a folder and ties
// them together. Nothing in the folder is ever run.
package project

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Aycan214/packgo/internal/gomod"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/npm"
)

// Load reads everything under a folder. target may also name a package.json
// or go.mod; its folder is then used.
func Load(ctx context.Context, target string) (*inventory.Project, *Tree, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return nil, nil, err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: no such folder", target)
	}
	if !info.IsDir() {
		if name := filepath.Base(abs); name != "package.json" && name != "go.mod" && !isLock(name) {
			return nil, nil, fmt.Errorf("%s is not a folder, a package.json or a go.mod", target)
		}
		abs = filepath.Dir(abs)
	}
	t, err := Walk(ctx, abs)
	if err != nil {
		return nil, nil, err
	}
	p := &inventory.Project{Root: abs}
	var npms, mods []*inventory.Manifest
	for _, f := range t.Files {
		dir := folder(f.Path)
		switch path.Base(f.Path) {
		case "package.json":
			if exampleFolder(dir) == always {
				p.Skipped = append(p.Skipped, f.Path)
				continue
			}
			data, err := t.Read(f.Path)
			m := &inventory.Manifest{Ecosystem: inventory.NPM, Path: f.Path, Dir: dir, NPM: &inventory.NPMManifest{}}
			if err != nil {
				m.Problem = err.Error()
			} else {
				m = npm.ParseManifest(data, f.Path, dir)
			}
			npms = append(npms, m)
		case "go.mod":
			if exampleFolder(dir) == always {
				p.Skipped = append(p.Skipped, f.Path)
				continue
			}
			data, err := t.Read(f.Path)
			if err != nil {
				return nil, nil, err
			}
			mods = append(mods, gomod.Parse(data, f.Path, dir))
		}
	}
	loadNPM(p, t, npms)
	loadGo(p, t, mods)
	return p, t, nil
}

func folder(file string) string {
	if d := path.Dir(file); d != "." {
		return d
	}
	return ""
}

type exampleKind int

const (
	no exampleKind = iota
	unlessMember
	always
)

// exampleFolder tells whether a folder holds packages that are not the
// project's own: test data never is, examples only are as workspace members.
func exampleFolder(dir string) exampleKind {
	kind := no
	for _, s := range strings.Split(dir, "/") {
		switch strings.ToLower(s) {
		case "testdata", "fixtures", "__fixtures__", "fixture", "__testfixtures__", "test-fixtures", "__mocks__", "__snapshots__":
			return always
		case "examples", "example", "samples", "sample", "templates", "template", "demos", "test", "tests", "__tests__", "e2e", "playground", "playgrounds", "sandbox", "sandboxes", "benchmark", "benchmarks", "boilerplate", "boilerplates":
			kind = unlessMember
		}
	}
	return kind
}

func loadNPM(p *inventory.Project, t *Tree, all []*inventory.Manifest) {
	slices.SortFunc(all, func(a, b *inventory.Manifest) int {
		if c := strings.Count(a.Path, "/") - strings.Count(b.Path, "/"); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	// Settings of every folder that can be a workspace root.
	settings := map[string]*inventory.Settings{}
	for _, m := range all {
		s := readSettings(t, m.Dir)
		if len(m.NPM.Workspaces) > 0 {
			s.Members = append(s.Members, m.NPM.Workspaces...)
		}
		settings[m.Dir] = s
		m.Settings = s
	}
	for _, f := range t.Files { // pnpm-workspace.yaml without a package.json
		if d := folder(f.Path); path.Base(f.Path) == "pnpm-workspace.yaml" && settings[d] == nil && exampleFolder(d) != always {
			settings[d] = readSettings(t, d)
		}
	}
	at := map[string]*inventory.Manifest{}
	for _, m := range all {
		at[m.Dir] = m
	}
	groups := map[string][]*inventory.Manifest{} // by the folder of the root
	var order []string
	for _, m := range all {
		root := m.Dir
		for d := m.Dir; d != ""; {
			d = folder(d)
			if s := settings[d]; s != nil && matchWorkspace(s.Members, strings.TrimPrefix(strings.TrimPrefix(m.Dir, d), "/")) {
				root = d
				m.Parent, m.Settings = at[d], s
				break
			}
		}
		if root == m.Dir && exampleFolder(m.Dir) == unlessMember {
			p.Skipped = append(p.Skipped, m.Path)
			continue
		}
		if m.Problem == "" && len(m.Deps) == 0 && len(m.NPM.Workspaces) == 0 && len(m.NPM.Scripts) == 0 && root == m.Dir && settings[m.Dir].Members == nil {
			continue // {"type": "module"} only sets how Node reads the folder
		}
		if groups[root] == nil {
			order = append(order, root)
		}
		groups[root] = append(groups[root], m)
		p.Manifests = append(p.Manifests, m)
	}
	for _, root := range order {
		members := groups[root]
		kind, others := chooseLock(t, root, members, settings[root])
		for _, m := range members {
			if m.Dir == root {
				m.OtherLocks = others
			}
			// A catalog keeps the real range in one place for all members.
			for _, d := range m.Deps {
				if name, ok := strings.CutPrefix(d.Range, "catalog:"); ok && m.Settings != nil {
					if name == "default" {
						name = ""
					}
					if r := m.Settings.Catalogs[name][d.Name]; r != "" {
						d.Range = r
						d.Real, d.Source = npm.Classify(d.Name, r)
					}
				}
			}
		}
		file := strings.TrimPrefix(root+"/"+kind, "/")
		if kind == "" {
			file = installed(t, root)
			if file == "" {
				continue
			}
		}
		// The lock file names folders relative to itself.
		type moved struct {
			m   *inventory.Manifest
			dir string
		}
		var restore []moved
		for _, m := range members {
			restore = append(restore, moved{m, m.Dir})
			m.Dir = strings.TrimPrefix(strings.TrimPrefix(m.Dir, root), "/")
		}
		var l *inventory.Lockfile
		if data, err := t.Read(file); err != nil {
			l = &inventory.Lockfile{Path: file, Kind: kind, Problem: err.Error(), Fix: "Check the file and run packgo again."}
		} else {
			l = npm.ParseLock(data, file, members)
		}
		for _, r := range restore {
			r.m.Dir = r.dir
		}
		if kind == "" && (l.Problem != "" || len(l.Packages) == 0) {
			continue
		}
		for _, r := range restore {
			r.m.Lock = l
		}
		p.Locks = append(p.Locks, l)
	}
}

// installed finds the package manager's own note of what is in node_modules.
func installed(t *Tree, root string) string {
	for _, name := range npm.InstalledNotes {
		file := strings.TrimPrefix(root+"/"+name, "/")
		if info, err := os.Lstat(filepath.Join(t.Root, filepath.FromSlash(file))); err == nil && info.Mode().IsRegular() {
			return file
		}
	}
	return ""
}

// chooseLock picks the lock file the project's package manager uses.
func chooseLock(t *Tree, root string, members []*inventory.Manifest, s *inventory.Settings) (kind string, others []string) {
	var found []string
	for _, name := range npm.LockNames {
		if t.Has(strings.TrimPrefix(root+"/"+name, "/")) {
			found = append(found, name)
		}
	}
	if len(found) == 0 {
		return "", nil
	}
	want := ""
	for _, m := range members {
		if m.Dir != root {
			continue
		}
		manager, _, _ := strings.Cut(m.NPM.PackageManager, "@")
		want = map[string]string{"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml", "yarn": "yarn.lock", "bun": "bun.lock"}[manager]
	}
	if want == "" && t.Has(strings.TrimPrefix(root+"/pnpm-workspace.yaml", "/")) {
		want = "pnpm-lock.yaml"
	}
	kind = found[0]
	if slices.Contains(found, want) {
		kind = want
	}
	for _, f := range found {
		if f != kind && !(kind == "bun.lock" && f == "bun.lockb") {
			others = append(others, f)
		}
	}
	return kind, others
}

func readSettings(t *Tree, dir string) *inventory.Settings {
	s := &inventory.Settings{Scopes: map[string]string{}, AllowsScripts: map[string]bool{}, Catalogs: map[string]map[string]string{}}
	file := func(name string) []byte {
		p := strings.TrimPrefix(dir+"/"+name, "/")
		if !t.Has(p) {
			return nil
		}
		data, err := t.Read(p)
		if err != nil {
			return nil
		}
		return data
	}
	at := func(name string) string { return strings.TrimPrefix(dir+"/"+name, "/") }
	for line := range strings.Lines(string(file(".npmrc"))) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(key, "#") || strings.HasPrefix(key, ";") {
			continue
		}
		key, value = strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), `"`)
		switch {
		case key == "registry":
			s.Registry = value
		case strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry"):
			s.Scopes[strings.TrimSuffix(key, ":registry")] = value
		case (key == "min-release-age" || key == "minimum-release-age" || key == "before") && value != "0" && value != "":
			s.Cooldown = at(".npmrc")
		}
	}
	yamlFile := func(name string) *yaml.Node {
		var doc yaml.Node
		if data := file(name); data == nil || yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
			return nil
		}
		return doc.Content[0]
	}
	if y := yamlFile("pnpm-workspace.yaml"); y != nil {
		s.Members = append(s.Members, yamlStrings(yamlKey(y, "packages"))...)
		if a := yamlKey(y, "minimumReleaseAge"); a != nil && a.Value != "0" {
			s.Cooldown = at("pnpm-workspace.yaml")
		}
		for _, k := range []string{"onlyBuiltDependencies"} {
			for _, n := range yamlStrings(yamlKey(y, k)) {
				s.AllowsScripts[n] = true
			}
		}
		yamlEach(yamlKey(y, "allowBuilds"), func(k string, v *yaml.Node) { s.AllowsScripts[k] = v.Value == "true" })
		catalog := func(name string, n *yaml.Node) {
			c := map[string]string{}
			yamlEach(n, func(k string, v *yaml.Node) { c[k] = v.Value })
			s.Catalogs[name] = c
		}
		catalog("", yamlKey(y, "catalog"))
		yamlEach(yamlKey(y, "catalogs"), catalog)
	}
	if y := yamlFile(".yarnrc.yml"); y != nil {
		if r := yamlKey(y, "npmRegistryServer"); r != nil {
			s.Registry = r.Value
		}
		yamlEach(yamlKey(y, "npmScopes"), func(k string, v *yaml.Node) {
			if r := yamlKey(v, "npmRegistryServer"); r != nil {
				s.Scopes["@"+strings.TrimPrefix(k, "@")] = r.Value
			}
		})
		if a := yamlKey(y, "npmMinimalAgeGate"); a != nil && a.Value != "0" {
			s.Cooldown = at(".yarnrc.yml")
		}
	}
	if strings.Contains(string(file("bunfig.toml")), "minimumReleaseAge") {
		s.Cooldown = at("bunfig.toml")
	}
	return s
}

func yamlKey(n *yaml.Node, key string) *yaml.Node {
	var out *yaml.Node
	yamlEach(n, func(k string, v *yaml.Node) {
		if k == key {
			out = v
		}
	})
	return out
}

func yamlEach(n *yaml.Node, f func(key string, value *yaml.Node)) {
	if n == nil || n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		v := n.Content[i+1]
		if v.Kind == yaml.AliasNode {
			v = v.Alias
		}
		f(n.Content[i].Value, v)
	}
}

func yamlStrings(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	var out []string
	for _, c := range n.Content {
		if c.Kind == yaml.ScalarNode {
			out = append(out, c.Value)
		}
	}
	return out
}

func loadGo(p *inventory.Project, t *Tree, mods []*inventory.Manifest) {
	for _, m := range mods {
		if exampleFolder(m.Dir) == unlessMember {
			p.Skipped = append(p.Skipped, m.Path)
			continue
		}
		p.Manifests = append(p.Manifests, m)
		m.Go.Vendored = vendored(t.Root, m.Dir)
		if m.Problem != "" {
			continue
		}
		file := strings.TrimPrefix(m.Dir+"/go.sum", "/")
		var sum []byte
		if t.Has(file) {
			sum, _ = t.Read(file)
			m.Lock = gomod.Lock(m, sum, file)
			p.Locks = append(p.Locks, m.Lock)
		} else {
			// go.mod alone already names every version; only the checksums
			// are missing.
			l := gomod.Lock(m, nil, m.Path)
			if len(l.Packages) > 0 {
				p.Locks = append(p.Locks, l)
			}
		}
	}
	for _, f := range t.Files {
		if path.Base(f.Path) != "go.work" || exampleFolder(folder(f.Path)) != no {
			continue
		}
		data, err := t.Read(f.Path)
		if err != nil {
			continue
		}
		dirs, err := gomod.ParseWork(data)
		if err != nil {
			continue
		}
		for _, d := range dirs {
			d = strings.TrimPrefix(path.Join(folder(f.Path), d), "./")
			if d == "." {
				d = ""
			}
			for _, m := range mods {
				if m.Dir == d && m.Name != "" {
					p.Work = append(p.Work, m.Name)
				}
			}
		}
	}
}

func vendored(root, dir string) bool {
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(dir), "vendor", "modules.txt"))
	return err == nil
}
