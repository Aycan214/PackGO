package jsimports

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Kind says how a module is loaded.
type Kind string

const (
	Static    Kind = "import"  // import … from, export … from
	Require   Kind = "require" // require(), import x = require()
	Dynamic   Kind = "import()"
	Resolve   Kind = "resolve"   // require.resolve(), import.meta.resolve()
	Mock      Kind = "mock"      // jest.mock(), vi.mock()
	Reference Kind = "reference" // /// <reference types>, @jsxImportSource
	Style     Kind = "style"     // @import, @use, @plugin in CSS
)

// Import is one module a file loads.
type Import struct {
	Spec string // as written: "lodash/merge", "./a"
	Line int
	Kind Kind
	// Type: only types are imported, so nothing of it runs.
	Type bool
}

// Literal is a string in the code that is not an import.
type Literal struct {
	Text string
	Line int
}

// Lines are the first and the last line of a part of a file.
type Lines struct{ From, To int }

// Unresolved is a require() or import() whose argument is computed.
type Unresolved struct {
	Line int
	// Prefix is the fixed text it starts with, e.g. "eslint-plugin-" or "./".
	Prefix string
}

// File is what one source file loads.
type File struct {
	Imports    []Import
	Strings    []Literal
	Unresolved []Unresolved
	Comments   []Literal
	// Samples are the lines of texts that take several, such as code that the
	// file writes somewhere else.
	Samples []Lines
	// Installed are paths into node_modules, as HTML and CSS use them.
	Installed []Literal
	JSX       bool // it has JSX, which the compiler turns into react calls
	// Keys are the names in front of a colon in an object that are written
	// without quotes: autoprefixer in {plugins: {autoprefixer: {}}}.
	Keys []Literal
}

var codeExt = map[string]bool{".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true, ".mts": true, ".cts": true, ".es6": true}
var markupExt = map[string]bool{".vue": true, ".svelte": true, ".astro": true, ".html": true, ".htm": true}
var styleExt = map[string]bool{".css": true, ".scss": true, ".sass": true, ".less": true, ".styl": true, ".pcss": true, ".postcss": true}

// Handles reports whether Scan understands a file, by its name.
func Handles(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return codeExt[ext] || markupExt[ext] || styleExt[ext] || ext == ".mdx"
}

// IsStyle reports whether a file is a style sheet.
func IsStyle(name string) bool { return styleExt[strings.ToLower(path.Ext(name))] }

// Scan finds the imports of a file. name decides how it is read.
func Scan(name string, src []byte) File {
	ext := strings.ToLower(path.Ext(name))
	text := string(src)
	var f File
	switch {
	case styleExt[ext]:
		f.style(text, 1)
	case markupExt[ext]:
		f.markup(text, ext)
	case ext == ".mdx":
		f.mdx(text)
	default:
		f.code(text, 1)
		f.JSX = ext == ".jsx" || ext == ".tsx" || (ext == ".js" && jsxClose.MatchString(text))
	}
	if !codeExt[ext] && strings.Contains(text, "node_modules/") {
		for _, m := range installed.FindAllStringSubmatchIndex(text, -1) {
			f.Installed = append(f.Installed, Literal{text[m[2]:m[3]], lineAt(text, m[0])})
		}
	}
	return f
}

var (
	installed      = regexp.MustCompile(`node_modules/([@\w][\w./@~-]*)`)
	jsxClose       = regexp.MustCompile(`</[A-Za-z][\w.]*>|/>`)
	scriptTag      = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	styleTag       = regexp.MustCompile(`(?is)<style\b([^>]*)>(.*?)</style\s*>`)
	langAttr       = regexp.MustCompile(`(?i)\blang\s*=\s*["']?([a-z]+)`)
	looseImport    = regexp.MustCompile(`\b(import|require)\s*\(\s*(?:"([^"\n]+)"|'([^'\n]+)')\s*\)`)
	docImport      = regexp.MustCompile(`\bimport\s*\(\s*(?:"([^"\n]+)"|'([^'\n]+)')\s*\)|@import\s+[^"'\n]*\sfrom\s+(?:"([^"\n]+)"|'([^'\n]+)')`)
	referenceTypes = regexp.MustCompile(`^///\s*<reference\s+types\s*=\s*["']([^"']+)["']`)
	jsxSource      = regexp.MustCompile(`@jsxImportSource\s+([^\s*]+)`)
	testEnv        = regexp.MustCompile(`@(?:jest|vitest)-environment\s+([^\s*]+)`)
	styleImport    = regexp.MustCompile(`@(import|use|forward|plugin|config|reference|require)\b([^;{}\n]*)`)
	styleString    = regexp.MustCompile(`"([^"\n]+)"|'([^'\n]+)'|url\(\s*([^"')\s]+)\s*\)`)
	styleURL       = regexp.MustCompile(`url\(\s*["']?~([^"')\s]+)|\bfrom\s+(?:"([^"\n]+)"|'([^'\n]+)')`)
	styleComment   = regexp.MustCompile(`(?s)/\*.*?\*/`)
	tailwind       = regexp.MustCompile(`@tailwind\s+\w+|@apply\s`)
)

func (f *File) add(spec string, line int, kind Kind, typeOnly bool) {
	if spec != "" && len(spec) < 512 {
		f.Imports = append(f.Imports, Import{spec, line, kind, typeOnly})
	}
}

func first(m []string) string {
	for _, s := range m[1:] {
		if s != "" {
			return s
		}
	}
	return ""
}

func (f *File) code(src string, line int) {
	l := lex(src, line)
	used := make([]bool, len(l.tokens))
	f.walk(l.tokens, used)
	for i, t := range l.tokens {
		if (t.kind == tString || t.kind == tTemplate) && !used[i] && t.text != "" && len(t.text) < 512 {
			f.Strings = append(f.Strings, Literal{t.text, t.line})
		}
		if t.kind == tIdent && i > 0 && i+1 < len(l.tokens) && l.tokens[i+1].kind == tPunct && l.tokens[i+1].text == ":" {
			if b := l.tokens[i-1]; b.kind == tPunct && (b.text == "{" || b.text == ",") {
				f.Keys = append(f.Keys, Literal{t.text, t.line})
			}
		}
	}
	f.Samples = append(f.Samples, l.long...)
	for _, c := range l.comments {
		f.Comments = append(f.Comments, Literal{c.text, c.line})
		if m := referenceTypes.FindStringSubmatch(c.text); m != nil {
			f.add(m[1], c.line, Reference, true)
		}
		if !strings.HasPrefix(c.text, "/*") {
			if m := testEnv.FindStringSubmatch(c.text); m != nil {
				f.Strings = append(f.Strings, Literal{m[1], c.line})
			}
			continue
		}
		at := func(off int) int { return c.line + strings.Count(c.text[:off], "\n") }
		for _, m := range docImport.FindAllStringSubmatchIndex(c.text, -1) {
			for g := 2; g < len(m); g += 2 {
				if m[g] >= 0 {
					f.add(c.text[m[g]:m[g+1]], at(m[0]), Reference, true)
				}
			}
		}
		if m := jsxSource.FindStringSubmatch(c.text); m != nil {
			f.add(m[1], c.line, Reference, false)
		}
		if m := testEnv.FindStringSubmatch(c.text); m != nil {
			f.Strings = append(f.Strings, Literal{m[1], c.line})
		}
	}
	slices.SortStableFunc(f.Imports, func(a, b Import) int { return a.Line - b.Line })
}

var mockCalls = map[string]bool{"mock": true, "unmock": true, "doMock": true, "dontMock": true, "doUnmock": true, "requireActual": true, "requireMock": true, "importActual": true, "importMock": true, "setMock": true, "createMockFromModule": true, "genMockFromModule": true, "unstable_mockModule": true, "deepUnmock": true}

// walk looks for the forms that load a module. used marks string tokens that
// belong to one of them.
func (f *File) walk(ts []token, used []bool) {
	is := func(i int, text string) bool {
		return i >= 0 && i < len(ts) && (ts[i].kind == tPunct || ts[i].kind == tIdent) && ts[i].text == text
	}
	str := func(i int) bool {
		return i < len(ts) && (ts[i].kind == tString || (ts[i].kind == tTemplate && !ts[i].open))
	}
	// generics skips <…> before the "(" of a call.
	generics := func(i int) int {
		if !is(i, "<") {
			return i
		}
		depth := 0
		for j := i; j < len(ts) && j < i+400; j++ {
			switch {
			case is(j, "<"):
				depth++
			case is(j, ">") && !is(j-1, "="):
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
		return i
	}
	// call reads the argument of a loading call whose "(" is at i.
	call := func(i int, kind Kind) {
		if !is(i, "(") || i+1 >= len(ts) {
			return
		}
		arg := i + 1
		switch {
		case str(arg) && (is(arg+1, ")") || is(arg+1, ",")):
			used[arg] = true
			f.add(ts[arg].text, ts[arg].line, kind, false)
		case kind == Mock:
		case str(arg) || ts[arg].kind == tTemplate: // "a" + b, `a${b}`
			used[arg] = true
			f.Unresolved = append(f.Unresolved, Unresolved{ts[arg].line, ts[arg].text})
		case is(arg, "["): // AMD: require(["a", "b"], …)
			for j := arg + 1; j < len(ts) && !is(j, "]"); j++ {
				if str(j) {
					used[j] = true
					f.add(ts[j].text, ts[j].line, Require, false)
				}
			}
		case !is(arg, ")"):
			// A condition with both names written out: a ? "x" : "y".
			found, choice := false, false
			for j, depth := arg, 0; j < len(ts) && j < arg+60; j++ {
				if is(j, "(") {
					depth++
				}
				if is(j, ")") {
					if depth == 0 {
						break
					}
					depth--
				}
				choice = choice || is(j, "?")
				if str(j) && choice && (is(j-1, "?") || is(j-1, ":")) {
					used[j], found = true, true
					f.add(ts[j].text, ts[j].line, kind, false)
				}
			}
			if !found {
				f.Unresolved = append(f.Unresolved, Unresolved{ts[arg].line, ""})
			}
		}
	}
	for i, t := range ts {
		if t.kind != tIdent {
			continue
		}
		member := is(i-1, ".") && !is(i-2, ".") // obj.import, but not ...import
		switch t.text {
		case "import":
			if member || is(i+1, ":") || is(i+1, "=") {
				continue
			}
			switch {
			case is(i+1, "("):
				call(i+1, Dynamic)
			case is(i+1, "."): // import.meta.resolve, import.defer("x")
				if is(i+2, "meta") {
					if is(i+3, ".") && is(i+4, "resolve") {
						call(i+5, Resolve)
					}
				} else {
					call(i+3, Dynamic)
				}
			case i+1 < len(ts) && ts[i+1].kind == tString:
				used[i+1] = true
				f.add(ts[i+1].text, ts[i+1].line, Static, false)
			default:
				f.clause(ts, used, i+1)
			}
		case "export":
			if member {
				continue
			}
			j := i + 1
			if is(j, "type") {
				j++
			}
			if is(j, "{") || is(j, "*") {
				f.clause(ts, used, i+1)
			}
		case "require":
			if member && !is(i-2, "module") {
				continue
			}
			if i > 0 && ts[i-1].kind == tIdent && ts[i-1].text == "function" {
				continue // function require() {}
			}
			if is(i+1, ".") && is(i+2, "resolve") {
				if is(i+3, "(") {
					call(i+3, Resolve)
				}
				continue
			}
			j := generics(i + 1)
			if is(j, "?") && is(j+1, ".") {
				j += 2
			}
			call(j, Require)
		case "module":
			// declare module "x" says that x has no types, not that it is used.
			if is(i-1, "declare") && i+1 < len(ts) && ts[i+1].kind == tString {
				used[i+1] = true
			}
		case "define":
			if !member {
				j := i + 1
				if is(j, "(") && str(j+1) && is(j+2, ",") { // define("name", […])
					j += 2
				}
				if is(j+1, "[") && (is(j, "(") || is(j, ",")) {
					for k := j + 2; k < len(ts) && !is(k, "]"); k++ {
						if str(k) {
							used[k] = true
							f.add(ts[k].text, ts[k].line, Require, false)
						}
					}
				}
			}
		case "jest", "vi", "vitest":
			// Calls can be chained: jest.mock("a").mock("b") — only the first
			// one has the name in front; the others are found below.
			if !member && is(i+1, ".") && i+2 < len(ts) && mockCalls[ts[i+2].text] {
				call(generics(i+3), Mock)
			}
		case "mock", "doMock", "unmock":
			if is(i-1, ".") && is(i-2, ")") && is(i+1, "(") {
				call(i+1, Mock)
			}
		}
	}
}

// clause reads what follows import or export up to `from "x"`.
func (f *File) clause(ts []token, used []bool, i int) {
	start := i
	typeOnly, depth, names, types := false, 0, 0, 0
	for ; i < len(ts) && i < start+4000; i++ {
		t := ts[i]
		switch t.kind {
		case tPunct:
			switch t.text {
			case "{":
				depth++
			case "}":
				depth--
			case ",", "*":
			default:
				return
			}
			if t.text == "*" {
				names++
			}
		case tString: // import { "string name" as x }, export * as "name"
			if depth == 0 && !(i > start && ts[i-1].kind == tIdent && ts[i-1].text == "as") {
				return
			}
		case tIdent:
			next := func(n int) token {
				if i+n < len(ts) {
					return ts[i+n]
				}
				return token{}
			}
			if t.text == "from" && depth == 0 && next(1).kind == tString {
				if i > start || names > 0 {
					used[i+1] = true
					f.add(next(1).text, next(1).line, Static, typeOnly || (types > 0 && types == names))
				}
				return
			}
			if (t.text == "type" || t.text == "typeof") && i == start {
				// `import type from "x"` and `import type, {a} from "x"`
				// name a default import "type".
				if n := next(1); !(n.kind == tPunct && n.text == ",") && !(n.text == "from" && next(2).kind == tString) {
					typeOnly = true
					continue
				}
			}
			switch {
			case depth == 0:
				names++
			case i > 0 && ts[i-1].kind == tPunct && (ts[i-1].text == "{" || ts[i-1].text == ","):
				names++
				if n := next(1); (t.text == "type" || t.text == "typeof") && n.kind == tIdent && n.text != "as" {
					types++
				}
			}
		default:
			return
		}
	}
}

func lineAt(src string, off int) int { return 1 + strings.Count(src[:off], "\n") }

func (f *File) markup(src, ext string) {
	rest := []byte(src)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if rest[i] != '\n' {
				rest[i] = ' '
			}
		}
	}
	if ext == ".astro" && strings.HasPrefix(strings.TrimLeft(src, " \t\r\n\ufeff"), "---") {
		start := strings.Index(src, "---") + 3
		if end := strings.Index(src[start:], "\n---"); end >= 0 {
			f.code(src[start:start+end], lineAt(src, start))
			blank(0, start+end+4)
		}
	}
	for _, m := range scriptTag.FindAllStringSubmatchIndex(src, -1) {
		attrs := src[m[2]:m[3]]
		blank(m[0], m[1])
		if a := strings.ToLower(attrs); strings.Contains(a, "json") || strings.Contains(a, "importmap") || strings.Contains(a, "template") {
			continue
		}
		f.code(src[m[4]:m[5]], lineAt(src, m[4]))
	}
	for _, m := range styleTag.FindAllStringSubmatchIndex(src, -1) {
		if l := langAttr.FindStringSubmatch(src[m[2]:m[3]]); l != nil {
			f.Strings = append(f.Strings, Literal{l[1], lineAt(src, m[0])})
		}
		f.style(src[m[4]:m[5]], lineAt(src, m[4]))
		blank(m[0], m[1])
	}
	for _, m := range looseImport.FindAllStringSubmatchIndex(string(rest), -1) {
		kind := Dynamic
		if src[m[2]:m[3]] == "require" {
			kind = Require
		}
		for g := 4; g < len(m); g += 2 {
			if m[g] >= 0 {
				f.add(src[m[g]:m[g+1]], lineAt(src, m[0]), kind, false)
			}
		}
	}
}

// mdx reads the import and export lines between the text of an MDX file.
func (f *File) mdx(src string) {
	fence := ""
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		text := strings.TrimSpace(lines[i])
		if fence != "" {
			if strings.HasPrefix(text, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(text, "```") || strings.HasPrefix(text, "~~~") {
			fence = text[:3]
			continue
		}
		if !strings.HasPrefix(lines[i], "import ") && !strings.HasPrefix(lines[i], "import{") && !strings.HasPrefix(lines[i], "export ") {
			continue
		}
		// The statement ends at the next empty line.
		j := i
		for j < len(lines) && strings.TrimSpace(lines[j]) != "" {
			j++
		}
		f.code(strings.Join(lines[i:j], "\n"), i+1)
		i = j
	}
}

func (f *File) style(src string, line int) {
	clean := styleComment.ReplaceAllStringFunc(src, func(s string) string { return strings.Repeat("\n", strings.Count(s, "\n")) })
	for _, m := range styleImport.FindAllStringSubmatchIndex(clean, -1) {
		at := line + strings.Count(clean[:m[0]], "\n")
		for _, s := range styleString.FindAllStringSubmatch(clean[m[4]:m[5]], -1) {
			f.add(first(s), at, Style, false)
		}
	}
	for _, m := range styleURL.FindAllStringSubmatchIndex(clean, -1) {
		for g := 2; g < len(m); g += 2 {
			if m[g] >= 0 {
				f.add(clean[m[g]:m[g+1]], line+strings.Count(clean[:m[0]], "\n"), Style, false)
			}
		}
	}
	if m := tailwind.FindStringIndex(clean); m != nil {
		f.Strings = append(f.Strings, Literal{"tailwindcss", line + strings.Count(clean[:m[0]], "\n")})
	}
}

var validName = regexp.MustCompile(`^(@[A-Za-z0-9~][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*$`)

// PackageOf returns the package a module name belongs to: "lodash" for
// "lodash/merge", "@babel/core" for "@babel/core/lib/x". It is "" for files,
// addresses, aliases such as "@/x" and names no package can have.
func PackageOf(spec string) string {
	// Webpack loaders: "style-loader!css-loader!./a.css".
	if i := strings.LastIndexByte(spec, '!'); i >= 0 {
		spec = spec[i+1:]
	}
	spec, _, _ = strings.Cut(spec, "?")
	spec = strings.TrimPrefix(spec, "~")
	switch {
	case spec == "", strings.ContainsAny(spec[:1], "./#$\x00"), strings.Contains(spec, ":"):
		return ""
	}
	parts := strings.SplitN(spec, "/", 3)
	name := parts[0]
	if strings.HasPrefix(spec, "@") {
		if len(parts) < 2 {
			return ""
		}
		name += "/" + parts[1]
	}
	if !validName.MatchString(name) {
		return ""
	}
	return name
}

// Loaders returns the packages in front of a webpack request.
func Loaders(spec string) []string {
	parts := strings.Split(spec, "!")
	var out []string
	for _, p := range parts[:len(parts)-1] {
		if n := PackageOf(p); n != "" {
			out = append(out, n)
		}
	}
	return out
}

var builtins = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields("assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib") {
		m[n] = true
	}
	return m
}()

// Builtin reports whether a module belongs to Node.js itself.
func Builtin(spec string) bool {
	if strings.HasPrefix(spec, "node:") || strings.HasPrefix(spec, "bun:") || spec == "bun" {
		return true
	}
	name, _, _ := strings.Cut(spec, "/")
	return builtins[name]
}
