package usage

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsontree"
	"github.com/Aycan214/packgo/internal/project"
)

// Gone says that source code of the project is not in the folder. Whatever
// PackGO doesn't find in the rest may be used there.
type Gone struct {
	// Reason explains it in a sentence, with Args; Fix brings the code back.
	Reason string
	Args   []any
	Fix    string
	// Maybe: what is missing is likely no code that uses these packages.
	Maybe bool

	at  string // the missing folder or file
	all bool   // it could be anywhere
	web bool   // it means nothing for Go
}

var (
	pageEntry  = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"'?#]+\.(?:jsx?|tsx?|mjs|mts))["'][^>]*>`)
	moduleType = regexp.MustCompile(`(?i)\btype\s*=\s*["']?module\b`)
	submodule  = regexp.MustCompile(`(?m)^\s*path\s*=\s*(.+?)\s*$`)
	sparseOn   = regexp.MustCompile(`(?mi)^\s*sparseCheckout\s*=\s*true\s*$`)
	docsName   = regexp.MustCompile(`(?i)^(docs?|documentation|website|site|screenshots?|images?|assets|media|fixtures?|benchmarks?)$`)
)

// findGone looks for signs that the folder is not the whole project.
func findGone(p *inventory.Project, t *project.Tree) []*Gone {
	var out []*Gone
	add := func(g *Gone) { out = append(out, g) }
	has := func(p string) bool { return p == "" || t.Has(p) || len(t.Under(p)) > 0 }

	git := filepath.Join(t.Root, ".git")
	for _, f := range []string{"config.worktree", "config"} {
		data, err := os.ReadFile(filepath.Join(git, f))
		if err == nil && sparseOn.Match(data) {
			g := &Gone{all: true}
			g.Reason = "this is a sparse Git checkout, so some of the source code is not here"
			g.Fix = "git sparse-checkout disable"
			add(g)
			break
		}
	}
	if data, err := t.Read(".gitmodules"); err == nil {
		for _, m := range submodule.FindAllSubmatch(data, -1) {
			if dir := path.Clean(string(m[1])); !has(dir) {
				g := &Gone{at: dir, Args: []any{dir}, Maybe: true}
				g.Reason = "%s is a Git submodule, and its files are not here"
				g.Fix = "git submodule update --init"
				add(g)
			}
		}
	}
	if _, err := os.Lstat(git); err != nil {
		for _, f := range t.Files {
			if path.Base(f.Path) == ".gitattributes" {
				if g := leftOut(t, f, has); g != nil {
					add(g)
				}
			}
		}
	}
	for _, l := range t.Outside {
		g := &Gone{at: l, Args: []any{l}, web: true}
		g.Reason = "%s is a link to a place outside of the project, which PackGO doesn't read"
		g.Fix = "run packgo on the folder that holds both"
		add(g)
	}
	for _, l := range t.Closed {
		g := &Gone{at: l, Args: []any{l}}
		g.Reason = "%s can't be opened"
		g.Fix = "run packgo as a user who may read it"
		add(g)
	}
	for _, m := range p.Manifests {
		if m.Ecosystem != inventory.NPM {
			continue
		}
		in := func(rel string) string { return strings.TrimPrefix(path.Join(m.Dir, rel), "/") }
		if data, err := t.Read(in("index.html")); err == nil {
			for _, s := range pageEntry.FindAllSubmatch(data, -1) {
				src := string(s[1])
				if !moduleType.Match(s[0]) || strings.Contains(src, ":") || strings.HasPrefix(src, "//") || strings.ContainsAny(src, "%{<") || has(in(src)) || has(in("public/"+src)) || has(in("static/"+src)) {
					continue
				}
				g := &Gone{at: in(src), Args: []any{in("index.html"), src}, web: true}
				g.Reason = "%s loads %s, and that file is not here"
				g.Fix = "restore the missing files"
				add(g)
			}
		}
		for _, name := range []string{"tsconfig.json", "jsconfig.json"} {
			data, err := t.Read(in(name))
			if err != nil {
				continue
			}
			n, err := jsontree.ParseLenient(data)
			if err != nil {
				continue
			}
			var first string
			for _, pattern := range n.Get("include").Strings() {
				fixed := pattern
				if i := strings.IndexAny(fixed, "*?"); i >= 0 {
					fixed = fixed[:strings.LastIndexByte(fixed[:i], '/')+1]
				}
				fixed = strings.Trim(path.Clean("/"+fixed), "/")
				switch {
				case strings.HasPrefix(pattern, "../") || strings.ContainsAny(pattern, "$") || has(in(fixed)):
					first = ""
				case strings.HasSuffix(fixed, ".d.ts") || strings.HasPrefix(fixed, "."):
					continue // made by a tool
				case first == "":
					first = fixed
					continue
				default:
					continue
				}
				break
			}
			if first == "" {
				continue
			}
			g := &Gone{at: in(first), Args: []any{in(name), first}, web: true}
			g.Reason = "%s names %s as the source code, and that is not here"
			g.Fix = "restore the missing files"
			add(g)
			break
		}
	}
	return out
}

// leftOut finds what the archive of a repository doesn't contain:
// "src export-ignore" in .gitattributes.
func leftOut(t *project.Tree, f project.File, has func(string) bool) *Gone {
	data, err := t.Read(f.Path)
	if err != nil {
		return nil
	}
	for line := range strings.Lines(string(data)) {
		w := strings.Fields(line)
		if len(w) < 2 || strings.HasPrefix(w[0], "#") || !slices.Contains(w[1:], "export-ignore") || strings.ContainsAny(w[0], "*?[!") {
			continue
		}
		name := strings.Trim(w[0], "/")
		name = strings.TrimPrefix(name, "./")
		base := path.Base(name)
		if ext := path.Ext(base); strings.HasPrefix(base, ".") || docsName.MatchString(base) || ext != "" && !partExt[ext] {
			continue
		}
		g := &Gone{Args: []any{name}}
		if strings.Contains(strings.TrimSuffix(w[0], "/"), "/") {
			g.at = strings.TrimPrefix(path.Join(folder(f.Path), name), "/")
			if has(g.at) {
				continue
			}
		} else if g.all = true; slices.ContainsFunc(t.Files, func(f project.File) bool { return strings.Contains("/"+f.Path+"/", "/"+name+"/") }) {
			continue
		}
		g.Reason = "this is an archive of the repository, and .gitattributes leaves %s out of it"
		g.Fix = "clone the repository instead of downloading an archive"
		return g
	}
	return nil
}

// goneFor returns the most telling of the signs for a manifest.
func goneFor(m *inventory.Manifest, list []*Gone) *Gone {
	var found *Gone
	for _, g := range list {
		if g.web && m.Ecosystem == inventory.Go || !g.all && m.Dir != "" && g.at != m.Dir && !strings.HasPrefix(g.at, m.Dir+"/") && !strings.HasPrefix(m.Dir, g.at+"/") {
			continue
		}
		if found == nil || found.Maybe && !g.Maybe {
			found = g
		}
	}
	return found
}
