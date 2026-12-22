package fixer

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/jsontree"
)

// flags are the marks that package-lock.json puts on a package. "npm ci
// --omit=dev" goes by them.
type flags struct{ dev, optional, devOptional, peer bool }

type edge struct {
	to             string
	optional, peer bool
}

// tree is a package-lock.json as npm sees it.
type tree struct {
	pkgs  map[string]*jsontree.Node
	edges map[string][]edge
	roots []string // the project's own packages
}

func readLock(data []byte) (*jsontree.Node, *tree, error) {
	root, err := jsontree.Parse(data)
	if err != nil {
		return nil, nil, err
	}
	pkgs := root.Get("packages")
	if !pkgs.IsObject() {
		return nil, nil, fmt.Errorf("no packages")
	}
	t := &tree{pkgs: map[string]*jsontree.Node{}, edges: map[string][]edge{}}
	for _, m := range pkgs.Members {
		t.pkgs[m.Key] = m.Value
		if !strings.Contains("/"+m.Key, "/node_modules/") {
			t.roots = append(t.roots, m.Key)
		}
	}
	for key, p := range t.pkgs {
		if p.Get("link").IsTrue() {
			t.edges[key] = append(t.edges[key], edge{to: p.Get("resolved").Text()})
			continue
		}
		add := func(section string, optional, peer bool) {
			for _, m := range p.Get(section).Entries() {
				opt := optional
				if peer && p.Get("peerDependenciesMeta").Get(m.Key).Get("optional").IsTrue() {
					continue // that alone doesn't keep a package installed
				}
				if section == "dependencies" && p.Get("optionalDependencies").Get(m.Key) != nil {
					opt = true
				}
				if to := t.resolve(key, m.Key); to != "" {
					t.edges[key] = append(t.edges[key], edge{to, opt, peer})
				}
			}
		}
		add("dependencies", false, false)
		add("optionalDependencies", true, false)
		add("peerDependencies", false, true)
	}
	return root, t, nil
}

// resolve finds what Node.js would load for a name in a package.
func (t *tree) resolve(from, name string) string {
	for dir := from; ; {
		if path.Base(dir) != "node_modules" {
			if key := strings.TrimPrefix(dir+"/node_modules/"+name, "/"); t.pkgs[key] != nil {
				return key
			}
		}
		if dir == "" {
			return ""
		}
		if dir = path.Dir(dir); dir == "." {
			dir = ""
		}
	}
}

// reach returns what is installed if some edges are left out.
func (t *tree) reach(dev, optional, peer bool) map[string]bool {
	seen := map[string]bool{}
	var queue []string
	visit := func(key string) {
		if key != "" && !seen[key] {
			seen[key] = true
			queue = append(queue, key)
		}
	}
	for _, r := range t.roots {
		if dev {
			for _, m := range t.pkgs[r].Get("devDependencies").Entries() {
				visit(t.resolve(r, m.Key))
			}
		}
		for _, e := range t.edges[r] {
			if (optional || !e.optional) && (peer || !e.peer) {
				visit(e.to)
			}
		}
	}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if slices.Contains(t.roots, key) {
			continue // its own dependencies are done above
		}
		for _, e := range t.edges[key] {
			if (optional || !e.optional) && (peer || !e.peer) {
				visit(e.to)
			}
		}
	}
	return seen
}

func (t *tree) flags() map[string]flags {
	all, noDev, noOpt, hard, noPeer := t.reach(true, true, true), t.reach(false, true, true), t.reach(true, false, true), t.reach(false, false, true), t.reach(true, true, false)
	out := map[string]flags{}
	for k := range all {
		f := flags{dev: !noDev[k], optional: !noOpt[k], peer: !noPeer[k]}
		f.devOptional = !f.dev && !f.optional && !hard[k]
		out[k] = f
	}
	return out
}

// tidy brings the packages of a lock file in line with its changed list of
// dependencies: those that nothing needs any more leave, and the marks of
// the others are set right.
func tidy(before, after []byte) (out []byte, gone int, err error) {
	_, was, err := readLock(before)
	if err != nil {
		return nil, 0, err
	}
	root, is, err := readLock(after)
	if err != nil {
		return nil, 0, err
	}
	old, now := was.flags(), is.flags()
	leaves := func(key string) bool {
		_, needed := now[key]
		if needed || slices.Contains(is.roots, key) {
			return false
		}
		if _, was := old[key]; was {
			return true
		}
		// Nested in a package that leaves.
		for dir := key; ; {
			i := strings.LastIndex(dir, "/node_modules/")
			if i < 0 {
				return false
			}
			dir = dir[:i]
			if _, was := old[dir]; was {
				_, needed := now[dir]
				return !needed
			}
		}
	}
	src := string(after)
	var cuts []cut
	mark := func(p *jsontree.Node, key string) {
		a, b := old[key], now[key]
		if a == b {
			return
		}
		for _, x := range []struct {
			name     string
			was, now bool
		}{{"dev", a.dev, b.dev}, {"devOptional", a.devOptional, b.devOptional}, {"optional", a.optional, b.optional}, {"peer", a.peer, b.peer}} {
			has := p.Get(x.name).IsTrue()
			switch {
			case x.was == x.now || has == x.now:
			case x.now:
				cuts = append(cuts, insertMark(src, p, x.name))
			default:
				cuts = append(cuts, without(p, func(m jsontree.Member) bool { return m.Key == x.name })...)
			}
		}
	}
	pkgs := root.Get("packages")
	for _, m := range pkgs.Members {
		if leaves(m.Key) {
			gone++
		} else {
			mark(m.Value, m.Key)
		}
	}
	cuts = append(cuts, without(pkgs, func(m jsontree.Member) bool { return leaves(m.Key) })...)
	// Format 2 has the older tree as well.
	var walk func(deps *jsontree.Node, prefix string)
	walk = func(deps *jsontree.Node, prefix string) {
		if !deps.IsObject() {
			return
		}
		cuts = append(cuts, without(deps, func(m jsontree.Member) bool { return leaves(prefix + m.Key) })...)
		for _, m := range deps.Members {
			if key := prefix + m.Key; !leaves(key) {
				mark(m.Value, key)
				walk(m.Value.Get("dependencies"), key+"/node_modules/")
			}
		}
	}
	walk(root.Get("dependencies"), "node_modules/")
	return apply(src, cuts), gone, nil
}

// insertMark puts "dev": true where npm would: simple values come before
// lists and objects, in alphabetical order after the first few.
func insertMark(src string, p *jsontree.Node, name string) cut {
	eol, indent := style(src, p)
	first := []string{"name", "version", "resolved", "integrity"}
	for _, m := range p.Members {
		if slices.Contains(first, m.Key) {
			continue
		}
		if m.Key > name || m.Value.Kind == jsontree.Object || m.Value.Kind == jsontree.Array {
			return cut{m.Start, m.Start, `"` + name + `": true,` + eol + indent}
		}
	}
	end := p.Members[len(p.Members)-1].Value.End
	return cut{end, end, "," + eol + indent + `"` + name + `": true`}
}
