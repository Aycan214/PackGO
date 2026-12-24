// Package usage decides whether a project needs the packages it declares.
//
// "Not used" is the claim with which tools of this kind lose their users'
// trust, so it is only made after every place that can name a package was
// looked at: imports, scripts and CI files, configuration (with the short
// names tools allow), other packages that need it, and plain mentions.
package usage

import (
	"bytes"
	"context"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsimports"
	"github.com/Aycan214/packgo/internal/project"
)

// Place is a spot in the project.
type Place struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

// Verdict is what the evidence says about a declared package.
type Verdict int

const (
	Used Verdict = iota
	// Unused: its name stands nowhere but in the manifest and lock file.
	Unused
	// ProbablyUnused: only documentation or a comment mentions it, or the
	// project loads some modules by computed names.
	ProbablyUnused
	// Unclear: something names it, but PackGO can't tell whether that is a use.
	Unclear
)

// Reasons to be here that are no use by the project itself.
const (
	LeansPeer     = "peer"     // on asks its user to install it
	LeansOptional = "optional" // on can use it if it is there
	LeansTypes    = "types"    // it holds the types of on
)

// Use is everything known about how a declared package is used.
type Use struct {
	Dep *inventory.Dependency
	// Code are imports from the project's own code, Types imports of types
	// only, Tests imports from tests, stories and configuration.
	Code, Types, Tests []Place
	// Other is a use without an import; Why explains it.
	Other []Place
	Why   string
	// Leans says that only another package, on, gives it a reason to be here.
	Leans string
	on    string
	// leaned is what it leaned on, before that turned out to be unused.
	leaned string
	// carries is a package that the project uses without listing it, and that
	// only packages without a use of their own bring along.
	carries   string
	carriesAt Place
	// shadow is an import of its name that loads a module of Node.js instead.
	shadow Place
	// hidden is an import of it in a file that Git ignores.
	hidden Place
	// Mentions are places that name it without clearly using it.
	Mentions []Place
	// word is a place where its name stands, but means something else.
	word Place
	// may is why a tool may load it without being told to.
	may     string
	mayArgs []any
	// Docs are mentions in documentation and comments.
	Docs []Place
	// Idle are the only files that import it, if no other file of the project
	// names any of them.
	Idle    []string
	Verdict Verdict
	// ByHand: it has a command that somebody may type without any script.
	ByHand bool
	// Reason explains the verdict in a sentence, for Unclear and
	// ProbablyUnused. Args belong to it.
	Reason string
	Args   []any
}

// Missing is a package the code imports without declaring it.
type Missing struct {
	Name   string
	Places []Place
	// Locked is the version another package happens to bring along.
	Locked *inventory.Package
	// Unsure says why it may be something else than a package.
	Unsure string
	// Shipped: more than build scripts and settings import it.
	Shipped bool
}

// Result is the usage of one manifest.
type Result struct {
	Manifest *inventory.Manifest
	Uses     map[string]*Use
	Missing  []Missing
	// Sources is how many code files were read.
	Sources int
	// Tests: there are test files.
	Tests bool
	// Computed is the first require() or import() with a computed name.
	Computed *Place
	// Bundler is the tool that packs the code, which makes the difference
	// between dependencies and devDependencies unimportant.
	Bundler string
	// Gone is set if source code of the project is missing in the folder.
	Gone *Gone
}

// Options adds what the registry knows and the lock file may not.
type Options struct {
	// Bins returns the commands of a package version; ok is false if unknown.
	Bins func(*inventory.Package) (names []string, ok bool)
	// Facts returns more about a package version; ok is false if unknown.
	Facts func(*inventory.Package) (k Known, ok bool)
	// Texts can have read the files already, nil makes new ones.
	Texts *Texts
}

// Known is what the registry says about a version.
type Known struct {
	Types bool // it has types of its own
	Stub  bool // it is an empty @types package, because the real one has types
}

type analysis struct {
	*Texts
	p       *inventory.Project
	t       *project.Tree
	opts    Options
	byDir   map[string]*inventory.Manifest
	results map[*inventory.Manifest]*Result
	// own are the names of the project's packages.
	own     map[string]bool
	skipped map[string]bool // folders of example manifests
	bases   map[string]bool // names of folders and files, without extension
	aliases map[string]bool // first segments of path aliases
	locked  map[string]*inventory.Package
	index   map[*inventory.Manifest]*index
	// anywhere is one import of a package from any file of the project, users
	// the parts of the project that import it.
	anywhere map[string]Place
	users    map[string]map[*inventory.Manifest]bool
	// links are the parts of the project whose files another part imports by
	// path; from nil if a path alias leads out of its folder.
	links map[*inventory.Manifest]map[*inventory.Manifest]bool
	// outward says where the path aliases lead that do so, by first segment.
	outward map[*inventory.Manifest]map[string][]*inventory.Manifest
	byName  map[string]*inventory.Manifest
	styles  map[string]bool // kinds of style sheets that something names
	// carried are the packages of the lock file that a part of the project
	// uses without listing them.
	carried map[*inventory.Manifest]map[string]Place
	brought lockedNames
	sources int // code files read in the whole project
	// want are the words that habits look for, signs the files that have them.
	want  []string
	signs map[string][]string
	// classes is what classify says about each file.
	classes map[string]fileKind
	kinds   map[string]bool // the extensions of all files
	// flat are the packages with an ESLint config of the new kind only.
	flat map[*inventory.Manifest]bool
	// subpaths are the parts of a package that the project imports.
	subpaths map[string]string
	// lent are the files of the project from which the settings of other
	// packages come, takes the packages that settings load. See lent.go.
	lent  map[string]map[*inventory.Manifest]bool
	takes []taken
}

// index speeds up the questions asked for every string of every file.
type index struct {
	bins   map[string]*Use // by command
	shorts map[string][]shortUse
}

type shortUse struct {
	tool string
	use  *Use
}

// scanned is what one file contributed.
type scanned struct {
	file  project.File
	code  jsimports.File
	words []word // from files that are not code
	kind  fileKind
	signs []string
	// protoc are the plugins that it tells protoc to run.
	protoc []word
	// plain are strings that are only a word like others.
	plain []word
	blank bool // nothing in it but comments
}

// AnalyzeNPM works out the usage of every package.json.
func AnalyzeNPM(ctx context.Context, p *inventory.Project, t *project.Tree, opts Options) (map[*inventory.Manifest]*Result, error) {
	texts := opts.Texts
	if texts == nil {
		texts = NewTexts(t)
	}
	a := &analysis{Texts: texts, p: p, t: t, opts: opts, byDir: map[string]*inventory.Manifest{}, results: map[*inventory.Manifest]*Result{}, own: map[string]bool{}, skipped: map[string]bool{}, bases: map[string]bool{}, aliases: map[string]bool{}, locked: map[string]*inventory.Package{}, index: map[*inventory.Manifest]*index{}, anywhere: map[string]Place{}, styles: map[string]bool{}, users: map[string]map[*inventory.Manifest]bool{}, links: map[*inventory.Manifest]map[*inventory.Manifest]bool{}, byName: map[string]*inventory.Manifest{}, signs: map[string][]string{}, kinds: map[string]bool{}, flat: map[*inventory.Manifest]bool{}, subpaths: map[string]string{}, lent: map[string]map[*inventory.Manifest]bool{}, outward: map[*inventory.Manifest]map[string][]*inventory.Manifest{}}
	for _, m := range p.Manifests {
		if m.Ecosystem != inventory.NPM || m.Problem != "" {
			continue
		}
		a.byDir[m.Dir] = m
		a.own[m.Name] = true
		a.byName[m.Name] = m
		r := &Result{Manifest: m, Uses: map[string]*Use{}}
		for _, d := range m.Deps {
			r.Uses[d.Name] = &Use{Dep: d}
		}
		a.results[m] = r
	}
	if len(a.byDir) == 0 {
		return a.results, nil
	}
	for m, r := range a.results {
		x := &index{bins: map[string]*Use{}, shorts: map[string][]shortUse{}}
		for _, d := range m.Deps {
			u := r.Uses[d.Name]
			for _, b := range a.bins(d) {
				// A command that is only guessed from the name comes second.
				if o := x.bins[b]; o == nil || a.guessed(o.Dep) && !a.guessed(d) {
					x.bins[b] = u
				}
			}
			for _, s := range shortNames(d.Name) {
				x.shorts[s.text] = append(x.shorts[s.text], shortUse{s.tool, u})
			}
		}
		a.index[m] = x
	}
	for _, s := range p.Skipped {
		if path.Base(s) == "package.json" {
			a.skipped[folder(s)] = true
		}
	}
	for _, l := range p.Locks {
		for _, pkg := range l.Packages {
			if pkg.Ecosystem == inventory.NPM && a.locked[pkg.Name] == nil {
				a.locked[pkg.Name] = pkg
			}
		}
	}
	a.nameLocked()
	a.want = a.wanted()
	for _, f := range t.Files {
		a.kinds[strings.ToLower(path.Ext(f.Path))] = true
		for d := f.Path; d != "" && d != "."; d = path.Dir(d) {
			base := path.Base(d)
			if i := strings.IndexByte(base, '.'); i > 0 {
				base = base[:i]
			}
			if a.bases[base] {
				if d != f.Path {
					break // its parents are in as well
				}
				continue
			}
			a.bases[base] = true
		}
	}
	files, err := a.scan(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range files {
		for _, w := range s.signs {
			a.signs[w] = append(a.signs[w], s.file.Path)
		}
		for _, i := range s.code.Imports { // "bootstrap/scss/bootstrap.scss"
			if name := jsimports.PackageOf(i.Spec); name != "" && len(i.Spec) > len(name) {
				a.subpaths[name] += " " + strings.ToLower(i.Spec[len(name):])
			}
			a.styles[strings.TrimPrefix(strings.ToLower(path.Ext(i.Spec)), ".")] = true
		}
		for _, l := range s.code.Strings {
			a.styles[strings.TrimPrefix(strings.ToLower(l.Text[strings.LastIndexByte(l.Text, '.')+1:]), ".")] = true
		}
	}
	for _, f := range t.Files {
		a.styles[strings.TrimPrefix(strings.ToLower(path.Ext(f.Path)), ".")] = true
	}
	for _, s := range files {
		a.collectAliases(s)
	}
	missing := map[*inventory.Manifest]map[string]*Missing{}
	for _, s := range files {
		a.file(s, missing)
	}
	a.lend(files)
	for _, m := range p.Manifests {
		if r := a.results[m]; r != nil {
			a.manifest(r)
		}
	}
	for _, m := range a.byDir {
		for _, w := range a.want {
			if slices.ContainsFunc(m.NPM.Scripts, func(s inventory.Script) bool { return strings.Contains(s.Command, w) }) {
				a.signs[w] = append(a.signs[w], m.Path+scriptsOf)
			}
			if slices.ContainsFunc(m.NPM.Extra, func(e inventory.Mention) bool { return strings.Contains(e.Text, strings.Trim(w, `"'`)) }) {
				a.signs[w] = append(a.signs[w], m.Path)
			}
		}
	}
	a.eslintKinds()
	tools := a.toolFiles(files)
	for _, m := range p.Manifests {
		if r := a.results[m]; r != nil {
			a.implied(r, tools)
		}
	}
	for _, r := range a.results {
		a.sources += r.Sources
	}
	a.readHidden()
	gone := append(findGone(p, t), a.findMade(files)...)
	for m, r := range a.results {
		r.Gone = goneFor(m, gone)
		a.decide(r)
	}
	if a.carriers() {
		for _, r := range a.results {
			a.decide(r)
		}
	}
	if err := a.echoes(ctx, files); err != nil {
		return nil, err
	}
	a.settle()
	if err := a.idle(ctx, files); err != nil {
		return nil, err
	}
	for m, r := range a.results {
		for _, miss := range missing[m] {
			r.Missing = append(r.Missing, *miss)
		}
		slices.SortFunc(r.Missing, func(x, y Missing) int { return strings.Compare(x.Name, y.Name) })
	}
	return a.results, nil
}

func folder(file string) string {
	if d := path.Dir(file); d != "." {
		return d
	}
	return ""
}

// scan reads the files with a few workers.
func (a *analysis) scan(ctx context.Context) ([]*scanned, error) {
	var list []project.File
	classes := make([]fileKind, len(a.t.Files))
	if err := each(ctx, len(classes), func(i int) { classes[i] = classify(a.t.Files[i].Path) }); err != nil {
		return nil, err
	}
	a.classes = make(map[string]fileKind, len(classes))
	for i, f := range a.t.Files {
		a.classes[f.Path] = classes[i]
		if classes[i] != kindSkip {
			list = append(list, f)
		}
	}
	out := make([]*scanned, len(list))
	names := map[string]bool{} // every name worth finding in plain text
	for _, m := range a.byDir {
		for _, d := range m.Deps {
			names[d.Name] = true
			for _, b := range a.bins(d) {
				names[b] = true
			}
			for _, s := range shortNames(d.Name) {
				names[s.text] = true
			}
		}
	}
	wide := maps.Clone(names) // in settings also what the lock file knows
	for name := range a.locked {
		wide[name] = true
	}
	for b := range a.brought.bins {
		wide[b] = true
	}
	for s := range a.brought.shorts {
		wide[s] = true
	}
	err := each(ctx, len(list), func(i int) {
		f := list[i]
		data, err := a.source(f)
		if err != nil || data == nil || isBinary(data) {
			return
		}
		s := &scanned{file: f, kind: a.classes[f.Path]}
		if s.kind != kindDocs {
			text := string(data)
			for _, w := range a.want {
				if strings.Contains(text, w) {
					s.signs = append(s.signs, w)
				}
			}
			for _, m := range protocOut.FindAllStringSubmatchIndex(text, -1) {
				s.protoc = append(s.protoc, word{text: "protoc-gen-" + text[m[2]:m[3]], line: 1 + strings.Count(text[:m[0]], "\n")})
			}
		}
		name := f.Path
		if nodeScript.Match(data) && !jsimports.Handles(name) {
			name += ".js"
			s.kind = classify(name)
		}
		if jsimports.Handles(name) {
			s.blank = len(bytes.TrimSpace(data)) > 0 && len(bytes.TrimSpace(comments.ReplaceAll(data, nil))) == 0
			s.code = jsimports.Scan(name, data)
			if !settings(s.file.Path, s.kind) {
				s.code.Keys = nil // names of anything
			}
			s.sift(string(data), names)
		} else {
			look := names
			if s.kind == kindConfig || s.kind == kindShell {
				look = wide
			}
			s.words = findWords(string(data), look)
			s.sift(string(data), names)
		}
		out[i] = s
	})
	return slices.DeleteFunc(out, func(s *scanned) bool { return s == nil }), err
}

var (
	comments   = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	nodeScript = regexp.MustCompile(`^#![^\n]*\b(node|tsx|ts-node|bun|zx)\b`)
	protocOut  = regexp.MustCompile(`--([a-z][\w-]*)_out\b`)
	// loads is how a line goes on in front of a name that something loads or
	// runs: spawn("nodemon"), loadPlugin(['anchor']).
	loads = regexp.MustCompile(`(?i)(require|import|load|run|exec|spawn|system|command|cmd|bin|popen|call|plugin|resolve|module|use|add|shell|external|install|sh|\$)\w*\s*[(:=]\s*\[?\s*["'` + "`" + `]$|\b(from|import)\s*["']$`)
)

// sift takes the strings that are ordinary words out of the ones that can
// mean a package: a provider can be called "resend", a tab "history".
func (s *scanned) sift(text string, names map[string]bool) {
	// Settings mean packages, unless it is just some code in config/.
	if settings(s.file.Path, s.kind) || s.kind == kindShell || s.kind == kindDocs {
		return
	}
	var lines []int // where each one starts
	means := func(name string, line int) bool {
		if lines == nil {
			lines = append(lines, 0)
			for i := range len(text) {
				if text[i] == '\n' {
					lines = append(lines, i+1)
				}
			}
			lines = append(lines, len(text))
		}
		if line < 1 || line >= len(lines) {
			return true
		}
		for from := lines[line-1]; ; {
			i := strings.Index(text[from:lines[line]], name)
			if i < 0 {
				return false
			}
			if meant(text[:from+i]) {
				return true
			}
			from += i + len(name)
		}
	}
	s.code.Strings = slices.DeleteFunc(s.code.Strings, func(l jsimports.Literal) bool {
		if l.Text == "tailwindcss" || !plainWord(l.Text) || !names[l.Text] || means(l.Text, l.Line) {
			return false
		}
		s.plain = append(s.plain, word{text: l.Text, line: l.Line})
		return true
	})
	s.words = slices.DeleteFunc(s.words, func(w word) bool {
		if w.comment || !w.quoted || !plainWord(w.text) || !ciCommand[w.text] && means(w.text, w.line) {
			return false
		}
		s.plain = append(s.plain, w)
		return true
	})
}

// meant reports whether the text in front of a name in quotes loads or runs
// that. The name can be anywhere in a list.
func meant(before string) bool {
	before = spaces.ReplaceAllString(before[max(0, len(before)-600):], " ")
	if at := inList.FindStringIndex(before); at != nil {
		before = before[:at[0]] + before[len(before)-1:]
	}
	return loads.MatchString(before[max(0, len(before)-80):])
}

var (
	inList = regexp.MustCompile(`(?:["'][^"']*["'] ?, ?)+["']$`)
	spaces = regexp.MustCompile(`\s+`)
)

func isBinary(data []byte) bool {
	return strings.IndexByte(string(data[:min(len(data), 4096)]), 0) >= 0
}

// owners returns the manifest a file belongs to and those above it, nearest
// first. example is true if the file belongs to test data or an example with
// a package.json of its own.
func (a *analysis) owners(file string) (list []*inventory.Manifest, example bool) {
	for d := folder(file); ; d = folder(d) {
		if m := a.byDir[d]; m != nil {
			list = append(list, m)
		} else if a.skipped[d] && len(list) == 0 {
			example = true
		}
		if d == "" {
			return list, example
		}
	}
}

func (a *analysis) use(ms []*inventory.Manifest, name string) *Use {
	for _, m := range ms {
		if u := a.results[m].Uses[name]; u != nil {
			return u
		}
	}
	return nil
}

// below is the path of a file inside the package it belongs to.
func (a *analysis) below(m *inventory.Manifest, file string) string {
	return strings.TrimPrefix(strings.TrimPrefix(file, m.Dir), "/")
}

func typesName(name string) string {
	return "@types/" + strings.Replace(strings.TrimPrefix(name, "@"), "/", "__", 1)
}

const maxPlaces = 50

func note(list *[]Place, p Place) {
	if len(*list) < maxPlaces {
		*list = append(*list, p)
	}
}

func (u *Use) other(p Place, why string) {
	note(&u.Other, p)
	if u.Why == "" {
		u.Why = why
	}
}

// file adds the evidence of one file.
func (a *analysis) file(s *scanned, missing map[*inventory.Manifest]map[string]*Missing) {
	ms, example := a.owners(s.file.Path)
	seen := func(name string, line int) {
		if _, ok := a.anywhere[name]; !ok {
			a.anywhere[name] = Place{s.file.Path, line}
			a.users[name] = map[*inventory.Manifest]bool{}
		}
		if len(ms) > 0 {
			a.users[name][ms[0]] = true
		} else {
			a.users[name][nil] = true
		}
	}
	for _, i := range s.code.Imports {
		if name := jsimports.PackageOf(i.Spec); name != "" {
			seen(name, i.Line)
		} else if len(ms) > 0 && strings.HasPrefix(i.Spec, ".") {
			if to, _ := a.owners(strings.TrimPrefix(path.Join("/", folder(s.file.Path), i.Spec), "/")); len(to) > 0 && to[0] != ms[0] {
				a.link(ms[0], to[0])
			}
		}
	}
	if s.kind == kindShell || s.kind == kindConfig {
		// A CI file at the top can run a tool that a package below declares.
		for _, w := range s.words {
			if !plainWord(w.text) {
				seen(w.text, w.line)
			}
		}
	}
	if len(ms) == 0 {
		return
	}
	r := a.results[ms[0]]
	if d := ms[0].Dir; d != "" && jsimports.Handles(s.file.Path) && (s.kind == kindConfig || s.kind == kindTest) {
		// A package that lies in scripts/ or tests/ has production code too.
		s.kind = classify(a.below(ms[0], s.file.Path))
	}
	r.Tests = r.Tests || s.kind == kindTest
	server := s.kind == kindConfig || slices.ContainsFunc(s.code.Imports, func(i jsimports.Import) bool { return onServer[strings.TrimPrefix(i.Spec, "node:")] })
	support := s.kind == kindTest || s.kind == kindConfig || example
	at := func(line int) Place { return Place{s.file.Path, line} }
	if s.kind != kindData && s.kind != kindDocs && jsimports.Handles(s.file.Path) && !jsimports.IsStyle(s.file.Path) {
		r.Sources++
	}
	for _, i := range s.code.Imports {
		for _, l := range jsimports.Loaders(i.Spec) {
			if u := a.use(ms, l); u != nil {
				u.other(at(i.Line), "loader")
			}
		}
		name := jsimports.PackageOf(i.Spec)
		if name == "" {
			continue
		}
		found := false
		if u := a.use(ms, name); u != nil {
			found = true
			switch {
			case (i.Spec == name || jsimports.Builtin(i.Spec) && placeholders[name]) && a.shadowed(ms[0], name, server):
				u.shadow = at(i.Line)
			case i.Type || i.Kind == jsimports.Reference:
				note(&u.Types, at(i.Line))
			case i.Kind == jsimports.Style, vagueDir.MatchString(a.below(ms[0], s.file.Path)) && !testFile.MatchString(s.file.Path):
				u.other(at(i.Line), "import")
			case support || i.Kind == jsimports.Mock:
				note(&u.Tests, at(i.Line))
			default:
				note(&u.Code, at(i.Line))
			}
		}
		if u := a.use(ms, typesName(name)); u != nil {
			found = true
			if real := find(ms[0], name, nil); real == nil || !a.typed(u.Dep, real) {
				note(&u.Types, at(i.Line))
			}
		}
		if found || example || i.Kind == jsimports.Style || i.Kind == jsimports.Reference || i.Kind == jsimports.Mock || i.Kind == jsimports.Resolve || i.Type || jsimports.Builtin(i.Spec) || a.own[name] || s.kind == kindTest || s.kind == kindDocs || support && testDir.MatchString(s.file.Path) || notShipped.MatchString(s.file.Path) {
			continue
		}
		a.missing(missing, ms, name, at(i.Line), !support && !vagueDir.MatchString(a.below(ms[0], s.file.Path)))
	}
	where := s.file.Path
	if flatConfig.MatchString(where) && !slices.ContainsFunc(s.code.Imports, func(i jsimports.Import) bool { return i.Spec == "@eslint/eslintrc" }) {
		where = "" // names of rules only, plugins are imported there
	}
	for _, l := range s.code.Strings {
		a.literal(ms, l.Text, at(l.Line), s.kind == kindConfig, where)
	}
	for _, w := range s.plain {
		if u := a.use(ms, w.text); u != nil && u.word.File == "" {
			u.word = at(w.line)
		}
	}
	for _, w := range s.protoc {
		for _, m := range ms {
			for _, u := range a.results[m].Uses {
				if !slices.Contains(a.bins(u.Dep), w.text) {
					continue
				}
				if s.kind == kindShell || s.kind == kindConfig {
					u.other(at(w.line), "command")
				} else {
					note(&u.Mentions, at(w.line))
				}
			}
		}
	}
	for _, k := range s.code.Keys {
		// {plugins: {autoprefixer: {}}} loads the package. Elsewhere such a
		// key can also be a setting that only has the same name.
		if u := a.use(ms, k.Text); u != nil && !settingKey[k.Text] {
			if strings.Contains(s.file.Path, "postcss") {
				u.other(at(k.Line), "config")
			} else {
				note(&u.Mentions, at(k.Line))
			}
		}
		if strings.Contains(strings.ToLower(s.file.Path), "eslint") {
			// settings: {"import/resolver": {typescript: {}, webpack: {…}}}
			if u := a.use(ms, "eslint-import-resolver-"+k.Text); u != nil {
				u.other(at(k.Line), "config")
			}
		}
	}
	for _, c := range s.code.Comments {
		for _, w := range findWords(c.Text, nil) {
			if u := a.use(ms, w.text); u != nil && !plainWord(w.text) {
				note(&u.Docs, at(c.Line+w.line-1))
			}
		}
	}
	for _, u := range s.code.Unresolved {
		switch {
		case u.Prefix != "" && strings.ContainsAny(u.Prefix[:1], "./"):
		case u.Prefix != "":
			// import(`prism-theme-${x}`) can load every package that starts so.
			for _, m := range ms {
				for name, use := range a.results[m].Uses {
					if strings.HasPrefix(name, u.Prefix) {
						use.other(at(u.Line), "computed")
					}
				}
			}
		case s.kind == kindCode && !example && r.Computed == nil:
			p := at(u.Line)
			r.Computed = &p
		}
	}
	for _, l := range s.code.Installed { // ../node_modules/x/dist/x.js in HTML
		if u := a.use(ms, jsimports.PackageOf(l.Text)); u != nil {
			u.other(at(l.Line), "path")
		}
	}
	compose := composeFile.MatchString(s.file.Path)
	for _, w := range s.words {
		p := at(w.line)
		if s.kind == kindConfig && plainWord(w.text) && !w.quoted && jsonFile.MatchString(s.file.Path) || s.kind == kindShell && ciCommand[w.text] || w.text == "tsx" && path.Base(s.file.Path) == "components.json" {
			continue // in a comment, or a setting of shadcn
		}
		if compose && plainWord(w.text) { // "redis" is a service and an image
			if u := a.use(ms, w.text); u != nil && u.word.File == "" && !w.comment {
				u.word = p
			}
			continue
		}
		kind := s.kind
		if w.comment {
			kind = kindDocs
		}
		switch kind {
		case kindDocs:
			if u := a.use(ms, w.text); u != nil && !plainWord(w.text) {
				note(&u.Docs, p)
			}
		case kindConfig, kindShell:
			a.command(ms, w.text, p)
			if s.kind == kindConfig || !plainWord(w.text) {
				a.literal(ms, w.text, p, s.kind == kindConfig, s.file.Path)
			}
		default:
			if plainWord(w.text) && !w.quoted {
				continue
			}
			if u := a.use(ms, w.text); u != nil {
				note(&u.Mentions, p)
			} else if u := a.binOwner(ms, w.text); u != nil { // plugins: [{local: protoc-gen-es}]
				note(&u.Mentions, p)
			}
		}
	}
}

// literal looks at a string that may name a package, in full or by the short
// form its tool accepts. where names the file or setting, so that "react" is
// eslint-plugin-react only in the settings of ESLint.
func (a *analysis) literal(ms []*inventory.Manifest, text string, p Place, config bool, where string) {
	if len(text) > 300 {
		return
	}
	if strings.ContainsAny(text, " \t\n") {
		// A command line: "eslint --fix", "tsc -p .".
		for i, w := range strings.Fields(text) {
			w = strings.Trim(w, `"'`)
			if i > 0 && !config {
				break
			}
			if config {
				a.command(ms, w, p)
			} else if u := a.binOwner(ms, w); u != nil {
				note(&u.Mentions, p)
			}
		}
		return
	}
	names := []string{jsimports.PackageOf(strings.TrimPrefix(text, "module:"))}
	if i := strings.LastIndex(text, "node_modules/"); i >= 0 {
		names = append(names, jsimports.PackageOf(text[i+len("node_modules/"):]))
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		if u := a.use(ms, name); u != nil {
			if config || len(names) > 1 {
				u.other(p, "config")
			} else {
				note(&u.Mentions, p)
			}
		} else if config {
			a.carry(ms, name, p)
		}
	}
	if !config {
		if u := a.binOwner(ms, text); u != nil {
			note(&u.Mentions, p)
		}
		return
	}
	where = strings.ToLower(where)
	for _, m := range ms {
		a.short(m, text, p, where)
	}
	for _, f := range forms(text) {
		for _, s := range a.brought.shorts[f] {
			if strings.Contains(where, s.tool) {
				a.carry(ms, s.name, p)
			}
		}
	}
}

// forms are the names that can be meant by "react", "react/recommended",
// "plugin:react/recommended" and "@scope/name/rule".
func forms(text string) []string {
	text = strings.TrimPrefix(text, "plugin:")
	out := []string{text}
	for i := 0; i < len(text) && len(out) < 4; i++ {
		if text[i] == '/' {
			out = append(out, text[:i])
		}
	}
	return out
}

// short looks for packages of m that a tool knows under a shorter name.
func (a *analysis) short(m *inventory.Manifest, text string, p Place, where string) {
	where = strings.ToLower(where)
	for _, f := range forms(text) {
		for _, s := range a.index[m].shorts[f] {
			if strings.Contains(where, s.tool) {
				s.use.other(p, "config")
			}
		}
	}
}

// command looks at a word of a command line.
func (a *analysis) command(ms []*inventory.Manifest, w string, p Place) {
	w = strings.TrimSuffix(strings.TrimPrefix(w, "./"), ";")
	if opt := strings.TrimLeft(w, "-"); opt != w {
		// "--tsx" is an option of another command, which may load tsx.
		if u := a.use(ms, opt); u != nil {
			note(&u.Mentions, p)
		}
	}
	if i := strings.LastIndex(w, "node_modules/.bin/"); i >= 0 {
		w = w[i+len("node_modules/.bin/"):]
	} else if i := strings.LastIndex(w, "node_modules/"); i >= 0 {
		w = w[i+len("node_modules/"):]
	}
	if u := a.binOwner(ms, w); u != nil {
		u.other(p, "command")
	} else {
		for _, name := range a.brought.bins[w] {
			a.carry(ms, name, p)
		}
	}
	if u := a.use(ms, jsimports.PackageOf(w)); u != nil && (jsimports.PackageOf(w) != w || a.binOwner(ms, w) == nil || !a.guessed(u.Dep) && slices.Contains(a.bins(u.Dep), w)) {
		u.other(p, "command")
	}
	if name := protocOut.FindStringSubmatch(w); name != nil {
		for _, m := range ms {
			for _, u := range a.results[m].Uses {
				if slices.Contains(a.bins(u.Dep), "protoc-gen-"+name[1]) {
					u.other(p, "command")
				}
			}
		}
	}
	if _, v, ok := strings.Cut(w, "="); ok && v != "" { // --require=x, --env=jsdom
		a.command(ms, strings.Trim(v, `"'`), p)
	} else if name, _, ok := strings.Cut(strings.TrimPrefix(w, "@"), "@"); ok && name != "" { // npx tool@1
		if strings.HasPrefix(w, "@") {
			name = "@" + name
		}
		if u := a.use(ms, name); u != nil {
			u.other(p, "command")
		}
	}
}

// settingKey are packages with the name of a common setting.
var settingKey = map[string]bool{"globals": true, "plugins": true, "rules": true, "extends": true, "env": true, "server": true, "build": true, "test": true, "url": true, "path": true, "port": true, "open": true, "watch": true, "mode": true, "entry": true, "output": true, "module": true, "resolve": true, "files": true, "ignores": true, "colors": true, "theme": true, "content": true, "assert": true, "util": true, "process": true, "events": true, "buffer": true, "crypto": true, "stream": true}

func (a *analysis) binOwner(ms []*inventory.Manifest, cmd string) *Use {
	if cmd == "" || strings.ContainsAny(cmd, "/\\$") {
		return nil
	}
	for _, m := range ms {
		if u := a.index[m].bins[cmd]; u != nil {
			return u
		}
	}
	return nil
}

// bins returns the commands a package brings along: what the lock file, the
// installed copy or the registry say, or else the usual ones.
func (a *analysis) bins(d *inventory.Dependency) []string {
	if d.Package != nil {
		if len(d.Package.Bin) > 0 && d.Package.Bin[0] != "" {
			return d.Package.Bin
		}
		if a.opts.Bins != nil {
			if b, ok := a.opts.Bins(d.Package); ok {
				return b
			}
		}
	}
	if b := knownBins[d.Real]; b != nil {
		return b
	}
	return []string{path.Base(d.Real)}
}

// guessed reports whether nobody knows the commands of a package.
func (a *analysis) guessed(d *inventory.Dependency) bool {
	if knownBins[d.Real] != nil {
		return false
	}
	if d.Package == nil {
		return true
	}
	if len(d.Package.Bin) > 0 && d.Package.Bin[0] != "" {
		return false
	}
	if a.opts.Bins != nil {
		if _, ok := a.opts.Bins(d.Package); ok {
			return false
		}
	}
	return true
}

// handCommand returns a command that a package is known to bring along, or "".
func (a *analysis) handCommand(d *inventory.Dependency) string {
	if d.Package != nil {
		if len(d.Package.Bin) > 0 && d.Package.Bin[0] != "" {
			return d.Package.Bin[0]
		}
		if a.opts.Bins != nil {
			if b, ok := a.opts.Bins(d.Package); ok {
				if len(b) == 0 {
					return ""
				}
				return b[0]
			}
		}
	}
	if b := knownBins[d.Real]; b != nil {
		return b[0]
	}
	return ""
}

// commandsUnknown reports whether a package has commands whose names nobody
// could tell. pnpm's lock file only says that there are some.
func (a *analysis) commandsUnknown(d *inventory.Dependency) bool {
	if d.Package == nil || len(d.Package.Bin) == 0 || d.Package.Bin[0] != "" || knownBins[d.Real] != nil {
		return false
	}
	if a.opts.Bins != nil {
		if _, ok := a.opts.Bins(d.Package); ok {
			return false
		}
	}
	return true
}

func (a *analysis) missing(all map[*inventory.Manifest]map[string]*Missing, ms []*inventory.Manifest, name string, p Place, shipped bool) {
	first, _, _ := strings.Cut(name, "/")
	if a.aliases[name] || a.aliases[first] || a.madeUp(ms, name) {
		return
	}
	a.carry(ms, name, p)
	m := ms[0]
	if all[m] == nil {
		all[m] = map[string]*Missing{}
	}
	x := all[m][name]
	if x == nil {
		x = &Missing{Name: name, Locked: a.lockedFor(m, name)}
		switch {
		case a.bases[first]:
			x.Unsure = "a file or folder of the project has the same name, so it may be an alias"
		case x.Locked == nil && m.Lock != nil && m.Lock.Problem == "":
			x.Unsure = "it is not in the lock file either, so it may be an alias or a module that a tool creates"
		}
		all[m][name] = x
	}
	x.Shipped = x.Shipped || shipped
	note(&x.Places, p)
}

// madeUp are modules that a framework creates while it builds.
func (a *analysis) madeUp(ms []*inventory.Manifest, name string) bool {
	scope, rest, _ := strings.Cut(name, "/")
	switch scope {
	case "@theme", "@theme-original", "@theme-init", "@site", "@generated":
		return a.use(ms, "@docusaurus/core") != nil
	case "@docusaurus":
		return a.use(ms, "@docusaurus/core") != nil && (rest != strings.ToLower(rest) || rest == "router" || rest == "constants")
	case "$app", "$env", "$lib", "$service-worker":
		return true
	}
	return false
}

func (a *analysis) lockedFor(m *inventory.Manifest, name string) *inventory.Package {
	if p := a.locked[name]; p != nil && p.Lock == m.Lock {
		return p
	}
	if m.Lock == nil {
		return nil
	}
	for _, p := range m.Lock.Packages {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// manifest adds the evidence in package.json itself: scripts and the settings
// of tools.
func (a *analysis) manifest(r *Result) {
	m := r.Manifest
	ms, _ := a.owners(m.Path)
	for _, s := range m.NPM.Scripts {
		for _, w := range splitCommand(s.Command) {
			a.command(ms, w, Place{m.Path, s.Line})
		}
	}
	for _, e := range m.NPM.Extra {
		a.literal(ms, e.Text, Place{m.Path, e.Line}, true, e.Under)
		if u := a.use(ms, toolOfKey[e.Under]); u != nil {
			u.other(Place{m.Path, e.Line}, "config")
		}
		if u := a.use(ms, e.Under); u != nil {
			u.other(Place{m.Path, e.Line}, "config")
		}
	}
	for _, d := range m.Deps {
		if bundlers[d.Name] && r.Bundler == "" {
			r.Bundler = d.Name
		}
	}
	for p := m.Parent; p != nil && r.Bundler == ""; p = p.Parent {
		for _, d := range p.Deps {
			if bundlers[d.Name] {
				r.Bundler = d.Name
			}
		}
	}
}

var commandSplit = regexp.MustCompile(`[\s;&|()<>"'` + "`" + `]+`)

func splitCommand(s string) []string {
	var out []string
	for _, w := range commandSplit.Split(s, -1) {
		if w != "" {
			out = append(out, w)
		}
	}
	return out
}

var (
	composeFile = regexp.MustCompile(`(?i)(^|/)(docker-)?compose[\w.-]*\.ya?ml$`)
	jsonFile    = regexp.MustCompile(`(?i)\.(jsonc?|prisma)$`)
	flatConfig  = regexp.MustCompile(`(^|/)eslint\.config\.[cm]?[jt]s$`)
)

// placeholders are packages without a purpose that have the name of a module
// of Node.js. No tool ever loads them.
var placeholders = map[string]bool{"fs": true, "child_process": true, "http": true, "https": true, "net": true, "tls": true, "dns": true, "crypto": true, "dgram": true, "cluster": true}

// onServer are modules that only code outside of the browser imports.
var onServer = map[string]bool{"fs": true, "fs/promises": true, "child_process": true, "net": true, "tls": true, "dns": true, "http2": true, "cluster": true, "worker_threads": true, "readline": true, "express": true, "koa": true, "fastify": true}

// shadowed reports whether an import of name loads a module of Node.js, and
// not the package. Bundlers take packages such as "events" for the browser,
// also when they bundle this package for somebody else.
func (a *analysis) shadowed(m *inventory.Manifest, name string, server bool) bool {
	if !jsimports.Builtin(name) {
		return false
	}
	if placeholders[name] || server {
		return true
	}
	if m.NPM.PublishesCode {
		return false
	}
	for ; m != nil; m = m.Parent {
		if slices.ContainsFunc(m.Deps, func(d *inventory.Dependency) bool { return bundlers[d.Name] }) {
			return false
		}
	}
	return true
}

// packers are tools that can leave packages out of what they build. The app
// has to bring those along, even if only another part of the project names them.
var packers = []string{"next", "nuxt", "nuxt3", "astro", "@sveltejs/kit", "@remix-run/dev", "@react-router/dev", "@solidjs/start", "vinxi", "nitro", "nitropack", "esbuild", "tsup", "tsdown", "rollup", "rolldown", "unbuild", "pkgroll", "bunchee", "@vercel/ncc", "electron", "electron-vite", "serverless", "serverless-esbuild", "wrangler", "@nestjs/cli", "nx", "webpack-node-externals", "expo", "react-native"}

func (a *analysis) link(from, to *inventory.Manifest) {
	if a.links[from] == nil {
		a.links[from] = map[*inventory.Manifest]bool{}
	}
	a.links[from][to] = true
}

// packs reports whether m may pack the code of another part of the project
// into its own build, and leave some packages out of it.
func (a *analysis) packs(m, part *inventory.Manifest) bool {
	if !slices.ContainsFunc(packers, func(n string) bool { return a.declares(m, n) }) {
		return false
	}
	seen := map[*inventory.Manifest]bool{}
	var walk func(x *inventory.Manifest) bool
	walk = func(x *inventory.Manifest) bool {
		if x == part || x == nil {
			return true
		}
		if seen[x] {
			return false
		}
		seen[x] = true
		for to := range a.links[x] {
			if walk(to) {
				return true
			}
		}
		return slices.ContainsFunc(x.Deps, func(d *inventory.Dependency) bool { return a.byName[d.Real] != nil && walk(a.byName[d.Real]) })
	}
	return part == nil || walk(m)
}

// mustList reports whether m has to list what another part of the project
// imports: apps for phones and the desktop only get the packages of their own
// list, and a bundler can be told to leave some out.
func (a *analysis) mustList(m, part *inventory.Manifest) bool {
	if !a.packs(m, part) {
		return false
	}
	if slices.ContainsFunc(native, func(n string) bool { return a.declares(m, n) }) {
		return true
	}
	return a.says(m, []string{"external", "External"}, nil) != ""
}

// elsewhere reports whether every part of the project that imports a package
// declares it itself, so that m doesn't have to.
func (a *analysis) elsewhere(m *inventory.Manifest, name string) bool {
	for user := range a.users[name] {
		if a.mustList(m, user) || !a.declaresApart(user, m, name) {
			return false
		}
	}
	return true
}

// outOfReach reports whether no part of the project that imports a package
// can get it from m: pnpm keeps what m lists in the folder of m.
func (a *analysis) outOfReach(m *inventory.Manifest, name string) bool {
	if m.Lock == nil || m.Lock.Kind != "pnpm-lock.yaml" {
		return false
	}
	for _, f := range a.signs["oist"] {
		if hoisting.MatchString(f) {
			return false
		}
	}
	for user := range a.users[name] {
		if above(m, user) || a.mustList(m, user) {
			return false
		}
	}
	return true
}

var hoisting = regexp.MustCompile(`(^|/)(\.npmrc|pnpm-workspace\.yaml|package\.json)$`)

// declaresApart reports whether a part of the project gets a package from
// its own package.json or one above it, other than m.
func (a *analysis) declaresApart(part, m *inventory.Manifest, name string) bool {
	for x := part; x != nil; x = x.Parent {
		if x != m && x.Find(name) != nil {
			return true
		}
	}
	return false
}

// noStyles reports whether a package only compiles style sheets of a kind that
// the project doesn't have.
func (a *analysis) noStyles(name string) bool {
	switch name {
	case "sass", "node-sass", "sass-embedded", "sass-loader":
		return !a.styles["scss"] && !a.styles["sass"]
	case "less", "less-loader":
		return !a.styles["less"]
	case "stylus", "stylus-loader":
		return !a.styles["styl"] && !a.styles["stylus"]
	}
	return false
}

// testRunners give test files their functions without an import.
var testRunners = map[string]bool{"mocha": true, "jest": true, "vitest": true, "jasmine": true, "ava": true, "tap": true, "tape": true, "karma": true, "cypress": true, "qunit": true, "@playwright/test": true, "nyc": true, "c8": true}

// peerOf returns another manifest of the project that has the package as a
// peer dependency. Its tests need somebody to install it.
func (a *analysis) peerOf(m *inventory.Manifest, name string) string {
	for _, other := range a.p.Manifests {
		if other != m && slices.ContainsFunc(other.Deps, func(d *inventory.Dependency) bool { return d.Name == name && d.Group == inventory.Peer }) {
			return other.Path
		}
	}
	return ""
}

// decide gives every package its verdict. A package that others lean on is
// as unused as they are, so it takes several rounds.
func (a *analysis) decide(r *Result) {
	idle := map[string]bool{}
	for _, u := range r.Uses {
		if u.leaned != "" { // from an earlier time
			u.Leans, u.on, u.leaned = LeansPeer, u.leaned, ""
		}
	}
	a.leaning(r, nil)
	for {
		a.verdicts(r, idle)
		n := len(idle)
		for name, u := range r.Uses {
			if u.Verdict == Unused || u.Verdict == ProbablyUnused {
				idle[name] = true
			}
		}
		if len(idle) == n {
			return
		}
		was := map[string]string{}
		for name, u := range r.Uses {
			if u.Leans != "" {
				was[name] = u.on
			}
		}
		a.leaning(r, idle)
		for name, on := range was {
			if u := r.Uses[name]; u.Leans == "" {
				u.leaned = on
			}
		}
	}
}

func (a *analysis) verdicts(r *Result, idle map[string]bool) {
	for name, u := range r.Uses {
		d := u.Dep
		u.ByHand = a.handCommand(d) != ""
		set := func(v Verdict, reason string, args ...any) { u.Verdict, u.Reason, u.Args = v, reason, args }
		switch {
		case len(u.Code)+len(u.Types)+len(u.Tests)+len(u.Other) > 0:
		case u.Leans == LeansPeer || u.Leans == LeansTypes:
		case d.Group == inventory.Peer || slices.Contains(d.Also, inventory.Peer):
			// The package asks its users for it; that is a use of its own.
		case d.Source == inventory.FromProject && r.Manifest.Parent == nil && len(r.Manifest.Settings.Members) > 0:
			// A workspace root links its members so that they get installed.
		case a.peerOf(r.Manifest, name) != "":
			set(Unclear, "%s expects it from the project it is installed in, so it may be here for that", a.peerOf(r.Manifest, name))
		case u.carries != "":
			set(Unclear, "%s uses %s, which the project does not list; this package brings it along", u.carriesAt.File, u.carries)
		case len(u.Mentions) > 0:
			set(Unclear, "%s names it, but not as an import", u.Mentions[0].File)
		case u.hidden.File != "":
			set(Unclear, "only %s imports it, a file that Git ignores", u.hidden.File)
		case u.shadow.File != "":
			set(ProbablyUnused, "%s imports this name, but Node.js has a module of its own with it and loads that one", u.shadow.File)
		case d.Source == inventory.FromProject || a.own[d.Real]:
			if r.Sources == 0 {
				set(Unclear, "it is another package of this project; it may be listed so that it gets built first")
			} else {
				set(ProbablyUnused, "it is another package of this project, and nothing in this one names it")
			}
		case a.anywhere[name].File != "" && a.elsewhere(r.Manifest, name):
			set(ProbablyUnused, "this package does not use it; %s, another part of the project, does, and declares it itself", a.anywhere[name].File)
		case a.anywhere[name].File != "" && a.outOfReach(r.Manifest, name):
			set(ProbablyUnused, "this package does not use it; %s, another part of the project, does, but pnpm doesn't let it have this copy", a.anywhere[name].File)
		case a.anywhere[name].File != "":
			set(Unclear, "this package does not use it, but %s, another part of the project, names it", a.anywhere[name].File)
		case a.noStyles(name):
			set(ProbablyUnused, "the project has no style sheets of this kind")
		case helpers[name] && r.Manifest.NPM.PublishesCode && d.Group != inventory.Dev:
			set(Unclear, "a compiler can add imports of it to the code that this package publishes")
		case u.may != "":
			set(Unclear, u.may, u.mayArgs...)
		case u.Leans == LeansOptional && a.asked(r.Manifest, u.on, name):
			set(Unclear, "%s can use it, but does not need it", u.on)
		case r.Tests && testRunners[name]:
			if s := testScript(r.Manifest); s != "" {
				set(ProbablyUnused, "the tests run with another command: %s", s)
			} else {
				set(Unclear, "the project has tests, and this may be what runs them")
			}
		case a.commandsUnknown(d) && len(r.Manifest.NPM.Scripts) > 0:
			set(Unclear, "it brings commands along, but their names are unknown without the registry")
		case typesOf(name) != "" && a.stub(d):
			set(ProbablyUnused, "it is empty, because %s has types of its own", typesOf(name))
		case typesOf(name) != "" && find(r.Manifest, typesOf(name), nil) != nil && a.typed(d, find(r.Manifest, typesOf(name), nil)):
			set(ProbablyUnused, "%s has types of its own, so nothing reads these", typesOf(name))
		case typesOf(name) != "" && u.leaned == "" && ambient.MatchString(name):
			set(Unclear, "TypeScript loads @types packages by itself, so PackGO can't see whether the code needs it")
		case a.sources == 0:
			set(Unclear, "PackGO found no source code that could use it")
		case pins[name]:
			set(Unclear, "it holds data for browserslist, and may be listed to give that a newer copy")
		case (d.Group == inventory.Dev || byHand[name]) && a.handCommand(d) != "":
			set(ProbablyUnused, "no script runs its command %s, but somebody may type it by hand", a.handCommand(d))
		case u.leaned != "":
			set(ProbablyUnused, "only %s needs it, and nothing uses that package", u.leaned)
		case typesOf(name) != "":
			set(ProbablyUnused, "it holds the types of %s, which no file imports", typesOf(name))
		case u.Leans == LeansOptional:
			set(ProbablyUnused, "%s can use it, but nothing in the project asks for that", u.on)
		case u.word.File != "":
			set(ProbablyUnused, "%s has this word, but loads nothing with it", u.word.File)
		case helpers[name]:
			set(ProbablyUnused, "only a compiler would add imports of it, and no setting asks for that")
		case len(u.Docs) > 0:
			set(ProbablyUnused, "only a comment or documentation names it (%s)", u.Docs[0].File)
		case r.Computed != nil:
			set(ProbablyUnused, "%s loads a module by a computed name, which PackGO can't follow", r.Computed.File)
		default:
			u.Verdict = Unused
		}
		if g := r.Gone; g != nil && (u.Verdict == Unused || u.Verdict == ProbablyUnused && !g.Maybe) {
			u.Verdict, u.Reason, u.Args = ProbablyUnused, g.Reason, g.Args
			if !g.Maybe {
				u.Verdict = Unclear
			}
		}
	}
}

// testScript is the command that runs the tests, unless it is npm's
// placeholder for one.
func testScript(m *inventory.Manifest) string {
	for _, s := range m.NPM.Scripts {
		if s.Name == "test" && !strings.Contains(s.Command, "no test specified") {
			return s.Command
		}
	}
	return ""
}

// typed reports whether a package has types of its own, so that nothing
// reads the ones in its @types package.
func (a *analysis) typed(types, real *inventory.Dependency) bool {
	if real.Package == nil || a.opts.Facts == nil || ambient.MatchString(types.Real) {
		return false
	}
	k, _ := a.opts.Facts(real.Package)
	return k.Types
}

// stub reports whether an @types package is empty.
func (a *analysis) stub(d *inventory.Dependency) bool {
	if d.Package == nil || a.opts.Facts == nil {
		return false
	}
	k, _ := a.opts.Facts(d.Package)
	return k.Stub
}
