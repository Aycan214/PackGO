// Package reach works out whether a Go project's code gets to a vulnerable
// package or function. It reads source files from the module cache, a vendor
// folder and the Go installation; it runs nothing and downloads nothing.
//
// It errs on the side of "reaches it": it follows the imports of every
// platform and build tag, and takes every mention of a method's name for a
// call. Only "nobody imports the package" and "nobody names the function"
// are certain, and only these lower a finding.
package reach

import (
	"bytes"
	"context"
	"go/build"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	gosemver "golang.org/x/mod/semver"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/gomod"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/usage"
)

// Level says how close the project's code gets.
type Level string

const (
	// Unknown: some source code is missing.
	Unknown Level = ""
	// NotImported: no build of the project contains the vulnerable package.
	NotImported Level = "not-imported"
	// NotNamed: the package is built in, but nothing names what is vulnerable.
	NotNamed Level = "not-referenced"
	// Referenced: some package of the build names it.
	Referenced Level = "referenced"
	// Called: the project's own code uses it.
	Called Level = "called"
)

// Answer is the result for one vulnerability.
type Answer struct {
	Level Level
	// TestsOnly: only the project's tests get there.
	TestsOnly bool
	// Sure: a function is named with its package, not only a method that
	// could belong to something else.
	Sure bool
	// Symbol is the function found, Places where the project uses it.
	Symbol string
	Places []scanner.Place
	// Via is the import path that names it, for Referenced.
	Via string
}

// Graph is every package a module's build can contain.
type Graph struct {
	root    string // of the project
	m       *inventory.Manifest
	usage   *usage.GoResult
	mods    []mod // longest path first
	goroot  string
	code    map[string]*pkg // by import path
	tests   map[string]*pkg
	missing map[string]bool // modules without source code
	wanted  map[string]bool // those that kept Ask from an answer
	needs   map[module.Version]*needs
	sources map[string][]byte // the project's own files
	// Fetched are go.mod files that the module cache doesn't have.
	Fetched map[module.Version][]byte
}

// needs is what the go.mod of a module says.
type needs struct {
	modules []module.Version
	// complete: it names every module that its packages import, directly or
	// not. The go command writes it so since Go 1.17.
	complete bool
	unknown  bool // it could not be read
}

type mod struct {
	path, dir string         // dir is "" if there is no source code
	real      module.Version // what a replace directive makes of it
}

type pkg struct {
	path    string
	files   []string // absolute
	imports []string
	known   bool
}

// Missing lists the modules whose source code isn't on this computer and
// left a question open.
func (g *Graph) Missing() []string {
	var out []string
	for m := range g.wanted {
		out = append(out, m)
	}
	slices.Sort(out)
	return out
}

// Packages counts the packages in the build, without tests.
func (g *Graph) Packages() int { return len(g.code) }

// CacheDir is where the go command keeps modules.
func CacheDir() string {
	if d := os.Getenv("GOMODCACHE"); d != "" {
		return d
	}
	gopath := filepath.SplitList(build.Default.GOPATH)
	if len(gopath) == 0 || gopath[0] == "" {
		return ""
	}
	return filepath.Join(gopath[0], "pkg", "mod")
}

// Root finds the Go installation, "" if there is none.
var Root = sync.OnceValue(func() string {
	var try []string
	if r := os.Getenv("GOROOT"); r != "" {
		try = append(try, r)
	}
	if p, err := exec.LookPath("go"); err == nil {
		if q, err := filepath.EvalSymlinks(p); err == nil {
			p = q
		}
		try = append(try, filepath.Dir(filepath.Dir(p)))
	}
	try = append(try, "/usr/local/go", "/usr/lib/go", `C:\Program Files\Go`)
	for _, r := range try {
		if _, err := os.Stat(filepath.Join(r, "src", "net", "http")); err == nil {
			return r
		}
	}
	return ""
})

// Build collects the packages of one module's build.
func Build(ctx context.Context, root string, m *inventory.Manifest, u *usage.GoResult) (*Graph, error) {
	g := &Graph{root: root, m: m, usage: u, goroot: Root(), missing: map[string]bool{}, wanted: map[string]bool{}, needs: map[module.Version]*needs{}, sources: map[string][]byte{}, Fetched: map[module.Version][]byte{}}
	cache := CacheDir()
	base := filepath.Join(root, filepath.FromSlash(m.Dir))
	for _, d := range m.Deps {
		dir, name, version, real := "", d.Name, d.Range, module.Version{}
		switch r := gomod.ReplaceFor(m.Go, d.Name, d.Range); {
		case m.Go.Vendored:
			dir = filepath.Join(base, "vendor", filepath.FromSlash(d.Name))
		case gomod.IsLocal(r):
			dir = filepath.FromSlash(r.New)
			if !filepath.IsAbs(dir) {
				dir = filepath.Join(base, dir)
			}
		default:
			if r != nil {
				name, version = r.New, r.NewVersion
			}
			p, err1 := module.EscapePath(name)
			v, err2 := module.EscapeVersion(version)
			if err1 == nil && err2 == nil && cache != "" {
				dir = filepath.Join(cache, filepath.FromSlash(p)+"@"+v)
				real = module.Version{Path: name, Version: version}
			}
		}
		if dir != "" {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				dir = ""
			}
		}
		if dir == "" && m.Go.Vendored {
			// Vendoring leaves out what the build doesn't need.
			dir = filepath.Join(base, "vendor", "\x00")
		}
		g.mods = append(g.mods, mod{d.Name, dir, real})
	}
	slices.SortFunc(g.mods, func(a, b mod) int { return len(b.path) - len(a.path) })

	var code, tests []string
	for spec, places := range u.Imports {
		tests = append(tests, spec)
		if slices.ContainsFunc(places, func(p usage.Place) bool { return !strings.HasSuffix(p.File, "_test.go") }) {
			code = append(code, spec)
		}
	}
	shared := map[string]*pkg{}
	var err error
	if g.code, err = g.walk(ctx, code, shared); err != nil {
		return nil, err
	}
	g.tests, err = g.walk(ctx, tests, shared)
	return g, err
}

// walk follows imports from the given packages. Packages already read come
// from shared.
func (g *Graph) walk(ctx context.Context, start []string, shared map[string]*pkg) (map[string]*pkg, error) {
	seen := map[string]*pkg{}
	level := slices.Clone(start)
	slices.Sort(level)
	for len(level) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var todo, fresh []*pkg
		var next []string
		for _, spec := range level {
			if spec == "C" || spec == "unsafe" || seen[spec] != nil {
				continue
			}
			p := shared[spec]
			if p == nil {
				p = &pkg{path: spec}
				shared[spec] = p
				todo = append(todo, p)
			}
			seen[spec] = p
			fresh = append(fresh, p)
		}
		var wg sync.WaitGroup
		slots := make(chan struct{}, min(runtime.NumCPU(), 8))
		for _, p := range todo {
			slots <- struct{}{}
			wg.Go(func() { g.read(p); <-slots })
		}
		wg.Wait()
		// Only the new ones: with the files of every platform together,
		// packages can import each other in a circle.
		for _, p := range fresh {
			if !p.known && !std(p.path) {
				g.missing[g.moduleOf(p.path)] = true
			}
			next = append(next, p.imports...)
		}
		slices.Sort(next)
		level = slices.Compact(next)
	}
	return seen, nil
}

// std reports whether an import path belongs to the standard library.
func std(spec string) bool {
	first, _, _ := strings.Cut(spec, "/")
	return !strings.Contains(first, ".")
}

func (g *Graph) moduleOf(spec string) string {
	for _, m := range g.mods {
		if spec == m.path || strings.HasPrefix(spec, m.path+"/") {
			return m.path
		}
	}
	return spec
}

func (g *Graph) dirs(spec string) []string {
	if std(spec) {
		if g.goroot == "" {
			return nil
		}
		return []string{filepath.Join(g.goroot, "src", filepath.FromSlash(spec))}
	}
	var out []string
	if g.m.Go.Vendored {
		out = append(out, filepath.Join(g.root, filepath.FromSlash(g.m.Dir), "vendor", filepath.FromSlash(spec)))
	} else {
		for _, m := range g.mods {
			if m.dir != "" && (spec == m.path || strings.HasPrefix(spec, m.path+"/")) {
				out = append(out, filepath.Join(m.dir, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(spec, m.path), "/"))))
			}
		}
	}
	if g.goroot != "" && strings.HasPrefix(spec, "golang.org/x/") {
		// The standard library has its own copy of some modules.
		out = append(out, filepath.Join(g.goroot, "src", "vendor", filepath.FromSlash(spec)))
	}
	return out
}

func (g *Graph) read(p *pkg) {
	for _, dir := range g.dirs(p.path) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name[0] == '_' || name[0] == '.' {
				continue
			}
			file := filepath.Join(dir, name)
			src, err := os.ReadFile(file)
			if err != nil || !usage.Buildable(src, "tools", "none") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), file, src, parser.ImportsOnly|parser.SkipObjectResolution)
			if f == nil || err != nil && len(f.Imports) == 0 {
				continue
			}
			p.known = true
			p.files = append(p.files, file)
			for _, i := range f.Imports {
				if spec, err := strconv.Unquote(i.Path.Value); err == nil {
					p.imports = append(p.imports, spec)
				}
			}
		}
		if p.known {
			break
		}
	}
	slices.Sort(p.imports)
	p.imports = slices.Compact(p.imports)
}

// Ask finds out how close the project gets to a vulnerability.
func (g *Graph) Ask(modulePath string, imports []advisory.GoImport) Answer {
	if len(imports) == 0 {
		// The advisory names no packages: any package of the module counts.
		return g.anyPackage(modulePath)
	}
	best := Answer{Level: NotImported}
	for _, i := range imports {
		a := g.ask(modulePath, i)
		if Closer(a, best) {
			best = a
		}
	}
	return best
}

func order(l Level) int {
	return slices.Index([]Level{NotImported, NotNamed, Unknown, Referenced, Called}, l)
}

func (g *Graph) anyPackage(modulePath string) Answer {
	for i, set := range []map[string]*pkg{g.code, g.tests} {
		for spec := range set {
			if g.moduleOf(spec) == modulePath {
				return Answer{Level: Referenced, TestsOnly: i == 1, Via: spec}
			}
		}
	}
	return g.absent(modulePath)
}

// absent is the answer for a package nobody imports, as far as PackGO sees.
func (g *Graph) absent(modulePath string) Answer {
	if g.unread(modulePath) {
		return Answer{Level: Unknown}
	}
	return Answer{Level: NotImported}
}

// unread reports whether source code is missing that could use a module. The
// go command only downloads what a build on this computer needs, so a module
// for another system is often missing. Its go.mod is there nevertheless, and
// says whether it has anything to do with the module in question.
func (g *Graph) unread(modulePath string) bool {
	if g.goroot == "" {
		return true
	}
	unread := false
	for path := range g.missing {
		i := slices.IndexFunc(g.mods, func(m mod) bool { return m.path == path })
		if modulePath == "stdlib" || path == modulePath || i < 0 || g.leadsTo(g.mods[i].real, modulePath, map[module.Version]bool{}) {
			g.wanted[path], unread = true, true
		}
	}
	return unread
}

// leadsTo reports whether the packages of a module could import modulePath.
func (g *Graph) leadsTo(v module.Version, modulePath string, seen map[module.Version]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	n := g.needs[v]
	if n == nil {
		n = &needs{}
		g.needs[v] = n
		data, err := g.goMod(v)
		if err == nil {
			var f *modfile.File
			if f, err = modfile.ParseLax("go.mod", data, nil); err == nil {
				for _, r := range f.Require {
					n.modules = append(n.modules, r.Mod)
				}
				n.complete = f.Go != nil && gosemver.Compare("v"+f.Go.Version, "v1.17") >= 0
			}
		}
		n.unknown = err != nil
	}
	if n.unknown {
		return true
	}
	if slices.ContainsFunc(n.modules, func(m module.Version) bool { return m.Path == modulePath }) {
		return true
	}
	return !n.complete && slices.ContainsFunc(n.modules, func(m module.Version) bool { return g.leadsTo(m, modulePath, seen) })
}

// goMod reads the go.mod of a module from the module cache or from Fetched.
func (g *Graph) goMod(m module.Version) ([]byte, error) {
	if data := g.Fetched[m]; data != nil {
		return data, nil
	}
	p, err := module.EscapePath(m.Path)
	if err != nil {
		return nil, err
	}
	v, err := module.EscapeVersion(m.Version)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(CacheDir(), "cache", "download", filepath.FromSlash(p), "@v", v+".mod"))
}

// Wanted lists the modules without source code whose go.mod isn't on this
// computer either. Fetched can take it.
func (g *Graph) Wanted() []module.Version {
	var out []module.Version
	for _, m := range g.mods {
		if g.missing[m.path] && m.real.Path == m.path {
			if _, err := g.goMod(m.real); err != nil {
				out = append(out, m.real)
			}
		}
	}
	return out
}

func (g *Graph) ask(modulePath string, i advisory.GoImport) Answer {
	set, tests := g.code, false
	if set[i.Path] == nil {
		if set, tests = g.tests, true; set[i.Path] == nil {
			return g.absent(modulePath)
		}
	}
	if len(i.Symbols) == 0 || slices.Contains(i.Symbols, "init") {
		a := Answer{Level: Referenced, TestsOnly: tests, Via: g.importer(set, i.Path)}
		for _, p := range g.usage.Imports[i.Path] {
			if tests || !strings.HasSuffix(p.File, "_test.go") {
				a.Level, a.Via, a.Sure = Called, "", true
				a.Places = append(a.Places, scanner.Place{File: p.File, Line: p.Line})
			}
		}
		return a
	}
	if a := g.own(i, tests); a.Level == Called {
		a.TestsOnly = tests
		return a
	}
	// Somewhere in the build: functions where the package is imported,
	// methods anywhere, because an interface hides where a value came from.
	names := methods(i)
	for _, spec := range slices.Sorted(maps.Keys(set)) {
		p := set[spec]
		if spec == i.Path {
			continue
		}
		imports := slices.Contains(p.imports, i.Path)
		if !imports && names == nil {
			continue
		}
		for _, file := range p.files {
			src, err := os.ReadFile(file)
			if err != nil {
				return Answer{Level: Unknown}
			}
			if at, name := method(src, names); at >= 0 {
				return Answer{Level: Referenced, TestsOnly: tests, Symbol: name, Via: spec}
			}
			if imports {
				if sym := g.function(file, src, i); sym != "" {
					return Answer{Level: Referenced, TestsOnly: tests, Symbol: sym, Via: spec}
				}
			}
		}
	}
	if g.unread(modulePath) {
		return Answer{Level: Unknown}
	}
	return Answer{Level: NotNamed, TestsOnly: tests, Via: g.importer(set, i.Path)}
}

// importer names a package that imports another one, for the explanation.
func (g *Graph) importer(set map[string]*pkg, spec string) string {
	if len(g.usage.Imports[spec]) > 0 {
		return ""
	}
	for _, s := range slices.Sorted(maps.Keys(set)) {
		if slices.Contains(set[s].imports, spec) {
			return s
		}
	}
	return ""
}

// methods lists the names of the vulnerable methods.
func methods(i advisory.GoImport) []string {
	var names []string
	for _, s := range i.Symbols {
		if _, m, ok := strings.Cut(s, "."); ok && token.IsExported(m) {
			names = append(names, m)
		}
	}
	return names
}

// method finds the first ".Name" for one of the names, -1 if there is none.
func method(src []byte, names []string) (at int, name string) {
	at = -1
	for _, n := range names {
		words(src, n, func(i int) bool {
			if before(src, i) != '.' {
				return true
			}
			if at < 0 || i < at {
				at, name = i, n
			}
			return false
		})
	}
	return at, name
}

// words calls f for every place where name stands as a whole word, until f
// returns false.
func words(src []byte, name string, f func(at int) bool) {
	for from := 0; ; {
		i := bytes.Index(src[from:], []byte(name))
		if i < 0 {
			return
		}
		i += from
		from = i + len(name)
		if (i == 0 || !wordByte(src[i-1])) && (from == len(src) || !wordByte(src[from])) && !f(i) {
			return
		}
	}
}

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= utf8.RuneSelf
}

// before returns the last byte before at that is no white space, 0 at the
// start of the file.
func before(src []byte, at int) byte {
	if t := bytes.TrimRight(src[:at], " \t\r\n"); len(t) > 0 {
		return t[len(t)-1]
	}
	return 0
}

// function returns the vulnerable function that a file names, "" if none.
func (g *Graph) function(file string, src []byte, i advisory.GoImport) string {
	local, ok := g.localName(file, src, i.Path)
	if !ok {
		return ""
	}
	for _, s := range i.Symbols {
		if strings.Contains(s, ".") {
			continue
		}
		if at := find(src, local, s); at >= 0 {
			return s
		}
	}
	return ""
}

// find looks for local.symbol in source code. A dot import has no prefix.
func find(src []byte, local, symbol string) int {
	at := -1
	words(src, symbol, func(i int) bool {
		if local != "." {
			const space = " \t\r\n"
			t, dot := bytes.CutSuffix(bytes.TrimRight(src[:i], space), []byte("."))
			t, name := bytes.CutSuffix(bytes.TrimRight(t, space), []byte(local))
			if !dot || !name || len(t) > 0 && wordByte(t[len(t)-1]) {
				return true
			}
			i = len(t)
		}
		at = i
		return false
	})
	return at
}

var majorSuffix = regexp.MustCompile(`^v[0-9]+$`)

// localName is the name a file uses for an imported package.
func (g *Graph) localName(file string, src []byte, spec string) (string, bool) {
	f, _ := parser.ParseFile(token.NewFileSet(), file, src, parser.ImportsOnly|parser.SkipObjectResolution)
	if f == nil {
		return "", false
	}
	for _, i := range f.Imports {
		if s, err := strconv.Unquote(i.Path.Value); err != nil || s != spec {
			continue
		}
		if i.Name != nil {
			return i.Name.Name, i.Name.Name != "_"
		}
		return g.packageName(spec), true
	}
	return "", false
}

// packageName reads the package clause, which can differ from the path.
func (g *Graph) packageName(spec string) string {
	for _, set := range []map[string]*pkg{g.code, g.tests} {
		if p := set[spec]; p != nil && len(p.files) > 0 {
			if f, _ := parser.ParseFile(token.NewFileSet(), p.files[0], nil, parser.PackageClauseOnly); f != nil && f.Name != nil {
				return f.Name.Name
			}
		}
	}
	base := path.Base(spec)
	if majorSuffix.MatchString(base) {
		base = path.Base(path.Dir(spec))
	}
	base, _, _ = strings.Cut(strings.TrimPrefix(base, "go-"), ".")
	return base
}

// own looks for direct uses in the project's own files.
func (g *Graph) own(i advisory.GoImport, tests bool) Answer {
	out := Answer{Level: NotNamed}
	names := methods(i)
	seen := map[string]bool{}
	for _, p := range g.usage.Imports[i.Path] {
		if seen[p.File] || !tests && strings.HasSuffix(p.File, "_test.go") {
			continue
		}
		seen[p.File] = true
		src := g.sources[p.File]
		if src == nil {
			var err error
			if src, err = os.ReadFile(filepath.Join(g.root, filepath.FromSlash(p.File))); err != nil {
				continue
			}
			g.sources[p.File] = src // asked again for every vulnerability
		}
		local, ok := g.localName(p.File, src, i.Path)
		if !ok {
			continue
		}
		for _, s := range i.Symbols {
			at := -1
			if _, _, isMethod := strings.Cut(s, "."); !isMethod {
				at = find(src, local, s)
			}
			if at >= 0 {
				if !out.Sure {
					out.Level, out.Sure, out.Symbol = Called, true, s
				}
				out.Places = append(out.Places, scanner.Place{File: p.File, Line: lineAt(src, at)})
				break
			}
		}
		// A method called in a file that imports the package is very likely
		// the vulnerable one.
		if len(out.Places) == 0 || out.Places[len(out.Places)-1].File != p.File {
			if at, name := method(src, names); at >= 0 {
				out.Level = Called
				if out.Symbol == "" {
					out.Symbol = name
				}
				out.Places = append(out.Places, scanner.Place{File: p.File, Line: lineAt(src, at)})
			}
		}
	}
	return out
}

func lineAt(src []byte, at int) int { return 1 + strings.Count(string(src[:at]), "\n") }

// Closer reports whether a gets closer to a vulnerability than b.
func Closer(a, b Answer) bool {
	return order(a.Level) > order(b.Level) || a.Level == b.Level && b.TestsOnly && !a.TestsOnly
}
