package usage

import (
	"path"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsimports"
	"github.com/Aycan214/packgo/internal/project"
)

// readHidden notes what the source files import that lie in the folder
// although Git ignores them. PackGO doesn't know whether they belong to the
// project, but a package that they import is not surely unused.
func (a *analysis) readHidden() {
	for _, f := range a.t.Hidden {
		if !jsimports.Handles(f.Path) {
			continue
		}
		data, err := a.t.Source(f)
		if err != nil || data == nil || isBinary(data) {
			continue
		}
		ms, _ := a.owners(f.Path)
		for _, i := range jsimports.Scan(f.Path, data).Imports {
			name := jsimports.PackageOf(i.Spec)
			if name == "" {
				continue
			}
			for _, n := range []string{name, typesName(name)} {
				if u := a.use(ms, n); u != nil && u.hidden.File == "" {
					u.hidden = Place{f.Path, i.Line}
				}
			}
		}
	}
}

var codeSuffixes = []string{"", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".vue", ".svelte", ".d.ts", "/index.ts", "/index.tsx", "/index.js"}

// findMade looks for imports of code that is not here because a tool makes
// it: Git ignores the file, and it does not exist. Such code can import
// packages that nothing else names.
func (a *analysis) findMade(files []*scanned) []*Gone {
	var out []*Gone
	found := map[*inventory.Manifest]bool{}
	for _, s := range files {
		if s.kind != kindCode {
			continue
		}
		ms, example := a.owners(s.file.Path)
		if len(ms) == 0 || example || found[ms[0]] {
			continue
		}
		for _, i := range s.code.Imports {
			if to := a.madeFile(ms[0], s.file.Path, i.Spec); to != "" {
				g := &Gone{at: to, Args: []any{s.file.Path, to}, Maybe: true, web: true}
				g.Reason = "%s imports %s, which a tool makes and which is not here"
				g.Fix = "run the build once, so that the generated code is there"
				out, found[ms[0]] = append(out, g), true
				break
			}
		}
	}
	return out
}

// madeFile returns the file that an import means if Git ignores it and it is
// not in the folder, or "".
func (a *analysis) madeFile(m *inventory.Manifest, from, spec string) string {
	if ext := path.Ext(spec); ext != "" && !partExt[ext] && slices.Contains([]string{".json", ".css", ".scss", ".sass", ".less", ".svg", ".png", ".jpg", ".md", ".mdx", ".html", ".wasm", ".txt", ".node"}, ext) {
		return ""
	}
	var bases []string
	if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
		bases = []string{path.Join("/", folder(from), spec)}
	} else if first, rest, ok := strings.Cut(spec, "/"); ok && rest != "" && (first == "@" || first == "~" || first == "#" || first == "src") {
		for _, d := range []string{"src", "app", ""} {
			bases = append(bases, path.Join("/", m.Dir, d, rest))
		}
	}
	made := ""
	for _, b := range bases {
		b = strings.TrimPrefix(b, "/")
		if slices.ContainsFunc(strings.Split(b, "/"), func(d string) bool { return project.Built(d) }) {
			return "" // the result of a build comes from code that is here
		}
		stem := strings.TrimSuffix(b, path.Ext(b)) // "./x.js" can mean x.ts
		for _, s := range codeSuffixes {
			if a.there(b+s) || s != "" && partExt[path.Ext(b)] && a.there(stem+s) {
				return ""
			}
			if made == "" && s != "" && strings.HasPrefix(s, ".") && a.t.Ignores(b+s) {
				made = b
			}
		}
	}
	return made
}

func (a *analysis) there(file string) bool {
	return a.t.Has(file) || slices.ContainsFunc(a.t.Hidden, func(f project.File) bool { return f.Path == file })
}
