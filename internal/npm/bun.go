package npm

import (
	"fmt"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsontree"
)

// bun reads bun.lock, Bun's text format: JSON with trailing commas. Its
// "packages" maps a path of names ("a/b" is the b nested under a) to
// ["name@version", registry, {dependencies…}, integrity].
func (b *builder) bun(data []byte) error {
	root, err := jsontree.ParseLenient(data)
	if err != nil {
		return err
	}
	if v := root.Get("lockfileVersion"); v != nil {
		b.lock.Format = v.Str
	}
	pkgs := root.Get("packages")
	if !pkgs.IsObject() && !root.Get("workspaces").IsObject() {
		return fmt.Errorf("it has neither \"packages\" nor \"workspaces\"")
	}
	type entry struct {
		pkg  *inventory.Package
		info *jsontree.Node
		link string
	}
	at := map[string]*entry{}
	for _, m := range pkgs.Entries() {
		items := m.Value.List()
		if len(items) == 0 {
			continue
		}
		name, version := splitID(items[0].Text())
		e := &entry{}
		at[m.Key] = e
		for _, i := range items {
			if i.IsObject() {
				e.info = i
				break
			}
		}
		if folder, ok := strings.CutPrefix(version, "workspace:"); ok {
			e.link = folder
			continue
		}
		p := &inventory.Package{Name: name, Version: version, Line: m.Line, Key: m.Key, Source: sourceOf(version)}
		if p.Source == inventory.FromPath {
			e.link = version
			continue
		}
		if p.Source == inventory.FromRegistry && !strings.Contains(version, "://") {
			if len(items) > 1 {
				p.Resolved = items[1].Text()
			}
			if len(items) > 3 {
				p.Integrity = items[3].Text()
			}
		} else {
			p.Resolved = version
		}
		p.Bin = binNames(e.info.Get("bin"), name)
		for _, d := range e.info.Get("peerDependencies").Entries() {
			p.Peers = append(p.Peers, d.Key)
		}
		p.OptionalPeers = e.info.Get("optionalPeers").Strings()
		p.Peers = without(p.Peers, p.OptionalPeers)
		e.pkg = b.add(p)
	}
	find := func(from, name string) *entry {
		for {
			key := name
			if from != "" {
				key = from + "/" + name
			}
			if e := at[key]; e != nil {
				return e
			}
			if from == "" {
				return nil
			}
			from = parentKey(from)
		}
	}
	for key, e := range at {
		if e.pkg == nil {
			continue
		}
		for _, g := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
			for _, d := range e.info.Get(g).Entries() {
				t := find(key, d.Key)
				ed := inventory.Edge{Name: d.Key, Range: d.Value.Text(), Optional: g == "optionalDependencies"}
				if t != nil {
					ed.To = t.pkg
				}
				if t != nil || g != "peerDependencies" {
					addEdge(e.pkg, ed)
				}
			}
		}
	}
	for _, w := range root.Get("workspaces").Entries() {
		imp := map[string]inventory.Resolution{}
		from := w.Value.Get("name").Text() // nested under the workspace's name
		if w.Key == "" {
			from = ""
		}
		for _, g := range []string{"peerDependencies", "devDependencies", "optionalDependencies", "dependencies"} {
			for _, d := range w.Value.Get(g).Entries() {
				r := inventory.Resolution{Range: d.Value.Text()}
				if t := find(from, d.Key); t != nil {
					r.Package = t.pkg
					if t.link != "" {
						r.Version = "link:" + t.link
					}
				}
				imp[d.Key] = r
			}
		}
		b.lock.Importers[w.Key] = imp
	}
	b.overrides(root.Get("overrides"))
	return nil
}

func (b *builder) overrides(n *jsontree.Node) {
	for _, e := range n.Entries() {
		if b.lock.Overrides == nil {
			b.lock.Overrides = map[string]bool{}
		}
		name, _ := splitID(e.Key)
		b.lock.Overrides[name] = true
	}
}

// parentKey drops the last package name of a path such as "a/@b/c".
func parentKey(key string) string {
	i := strings.LastIndexByte(key, '/')
	if i < 0 {
		return ""
	}
	if j := strings.LastIndexByte(key[:i], '/'); strings.HasPrefix(key[j+1:], "@") {
		if j < 0 {
			return ""
		}
		return key[:j]
	}
	return key[:i]
}

func without(list, drop []string) []string {
	var out []string
	for _, s := range list {
		found := false
		for _, d := range drop {
			found = found || d == s
		}
		if !found {
			out = append(out, s)
		}
	}
	return out
}
