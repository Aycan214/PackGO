package usage

import (
	"encoding/json"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsimports"
)

// Settings can take over the ones that another package hands out. What such a
// package only names, the tool looks for next to the app and not next to that
// package. So if it belongs to the project, its files are read as if they were
// settings of the app. Any other one is a place that PackGO can't look into.

// taken is a package, or a part of one, that a settings file loads.
type taken struct {
	from       string // the settings file
	line       int
	name, part string   // "@x/eslint-config" and "mocha.js"
	tools      []string // the ones that read the settings file
}

// lender matches the names of packages that hand out settings.
var lender = regexp.MustCompile(`(^|[-/])(configs?|presets?|settings|style-guide)(-|$)`)

// quotedPath matches a name or path in settings that are not code.
var quotedPath = regexp.MustCompile(`["']((?:@|\.|\w)[\w@./-]*)["']`)

// lend follows the settings files of every package.
func (a *analysis) lend(files []*scanned) {
	byPath := map[string]*scanned{}
	parts := map[*inventory.Manifest][]*scanned{}
	for _, s := range files {
		if s.kind != kindCode && s.kind != kindConfig && s.kind != kindData {
			continue
		}
		byPath[s.file.Path] = s
		if ms, _ := a.owners(s.file.Path); len(ms) > 0 {
			parts[ms[0]] = append(parts[ms[0]], s)
		}
	}
	at := func(file string) []*scanned { // "./base" can mean base.js and base/index.js
		if s := byPath[file]; s != nil {
			return []*scanned{s}
		}
		for _, f := range []string{file, file + "/index"} {
			for ext := range settingsExt {
				if s := byPath[f+ext]; s != nil {
					return []*scanned{s}
				}
			}
		}
		return nil
	}
	for m, own := range parts {
		for _, s := range own {
			if s.kind != kindConfig {
				continue
			}
			seen := map[*scanned]bool{s: true}
			for todo := []*scanned{s}; len(todo) > 0; {
				x := todo[0]
				todo = todo[1:]
				for _, t := range a.taken(x) {
					var next []*scanned
					if p := a.byName[t.name]; p != nil && p != m {
						next = a.handed(p, t.part, parts[p], at)
					} else if t.name == "" { // a path
						next = at(strings.TrimPrefix(path.Join("/", folder(x.file.Path), t.part), "/"))
					} else if x == s && p == nil {
						t.tools = toolsOf(t.from, &sync.Map{})
						a.takes = append(a.takes, t)
					}
					for _, n := range next {
						if ms, _ := a.owners(n.file.Path); !seen[n] && len(ms) > 0 && ms[0] != m {
							seen[n] = true
							todo = append(todo, n)
							a.lentTo(m, s.file.Path, n)
						}
					}
				}
			}
		}
	}
}

var settingsExt = map[string]bool{".js": true, ".cjs": true, ".mjs": true, ".ts": true, ".mts": true, ".cts": true, ".json": true, ".jsonc": true}

// taken lists what a settings file loads: packages of the project, those that
// hand out settings, and files by their path.
func (a *analysis) taken(s *scanned) []taken {
	var out []taken
	add := func(spec string, line int) {
		if strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") {
			out = append(out, taken{from: s.file.Path, line: line, part: spec})
		} else if name := jsimports.PackageOf(spec); name != "" && (a.byName[name] != nil || lender.MatchString(name) && name != "config" && name != "jest-config") {
			out = append(out, taken{from: s.file.Path, line: line, name: name, part: strings.TrimPrefix(strings.TrimPrefix(spec, name), "/")})
		}
	}
	for _, i := range s.code.Imports {
		if !i.Type && i.Kind != jsimports.Style {
			add(i.Spec, i.Line)
		}
	}
	for _, l := range s.code.Strings {
		add(l.Text, l.Line)
	}
	if ext := strings.ToLower(path.Ext(s.file.Path)); !jsimports.Handles(s.file.Path) && (ext == ".json" || ext == ".jsonc" || ext == ".json5" || strings.HasSuffix(ext, "rc")) {
		if data, err := a.source(s.file); err == nil {
			for _, x := range quotedPath.FindAllSubmatchIndex(data, 200) {
				add(string(data[x[2]:x[3]]), 1+strings.Count(string(data[:x[2]]), "\n"))
			}
		}
	}
	return out
}

// handed returns the files that a package of the project gives out under a
// name: "exports" says so, or the path. The build may have made the file from
// another one, which has the same name then.
func (a *analysis) handed(p *inventory.Manifest, part string, files []*scanned, at func(string) []*scanned) []*scanned {
	var pkg struct {
		Main    string `json:"main"`
		Exports any    `json:"exports"`
	}
	if data, err := a.read(p.Path); err == nil {
		_ = json.Unmarshal(data, &pkg)
	}
	names := exported(pkg.Exports, part)
	if len(names) == 0 && part == "" {
		names = []string{pkg.Main, "index"}
	} else if len(names) == 0 {
		names = []string{part}
	}
	for _, n := range names {
		if n != "" {
			if s := at(path.Join(p.Dir, n)); s != nil {
				return s
			}
		}
	}
	var out []*scanned
	for _, n := range names {
		word := firstWord(n)
		for _, s := range files {
			below := a.below(p, s.file.Path)
			if word != "" && firstWord(below) == word && (word != "index" || strings.Count(below, "/") < 2) {
				out = append(out, s)
			}
		}
	}
	return out
}

// firstWord is "postcss" for "dist/postcss.config.js".
func firstWord(file string) string {
	base, _, _ := strings.Cut(strings.ToLower(path.Base(file)), ".")
	return base
}

// exported looks a part up in "exports" of a package.json.
func exported(x any, part string) []string {
	var paths func(x any) []string
	paths = func(x any) (out []string) {
		switch x := x.(type) {
		case string:
			return []string{x}
		case []any:
			for _, y := range x {
				out = append(out, paths(y)...)
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				if k != "types" {
					out = append(out, paths(x[k])...)
				}
			}
		}
		return out
	}
	list, _ := x.(map[string]any)
	key := "."
	if part != "" {
		key = "./" + part
	}
	if v, ok := list[key]; ok {
		return paths(v)
	}
	for k, v := range list {
		if before, after, ok := strings.Cut(k, "*"); ok && len(key) >= len(before)+len(after) && strings.HasPrefix(key, before) && strings.HasSuffix(key, after) {
			out := paths(v)
			for i := range out {
				out[i] = strings.ReplaceAll(out[i], "*", key[len(before):len(key)-len(after)])
			}
			return out
		}
	}
	if part == "" && !slices.ContainsFunc(slices.Collect(maps.Keys(list)), func(k string) bool { return strings.HasPrefix(k, ".") }) {
		return paths(x) // a path, or conditions
	}
	return nil
}

// lentTo adds what a file of another package names to the uses of m, whose
// settings lead there.
func (a *analysis) lentTo(m *inventory.Manifest, settings string, s *scanned) {
	file := s.file.Path
	if a.lent[file] == nil {
		a.lent[file] = map[*inventory.Manifest]bool{}
	}
	a.lent[file][m] = true
	where := settings + " " + file
	if flatConfig.MatchString(settings) {
		return // plugins are imported there, and strings are names of rules
	}
	uses := a.results[m].Uses
	name := func(text string, line int) {
		if u := uses[jsimports.PackageOf(strings.TrimPrefix(text, "module:"))]; u != nil {
			u.other(Place{file, line}, "config")
		}
		a.short(m, text, Place{file, line}, where)
	}
	for _, l := range s.code.Strings {
		name(l.Text, l.Line)
	}
	for _, w := range s.words {
		if w.quoted && !w.comment {
			name(w.text, w.line)
		}
	}
	for _, k := range s.code.Keys {
		if u := uses[k.Text]; u != nil && !settingKey[k.Text] && strings.Contains(where, "postcss") {
			u.other(Place{file, k.Line}, "config")
		}
	}
}

// concerns reports whether a settings file says something about m: it lies in
// m or above it, or the settings of m load it.
func (a *analysis) concerns(file string, m *inventory.Manifest) bool {
	if m.Dir == "" || strings.HasPrefix(file, m.Dir+"/") || a.lent[file][m] {
		return true
	}
	ms, _ := a.owners(file)
	return len(ms) == 0 || above(ms[0], m)
}

// unseen returns the package that settings of a tool come from, if it isn't
// one of the project.
func (a *analysis) unseen(m *inventory.Manifest, tool string, idle map[string]bool) string {
	for _, t := range a.takes {
		if a.concerns(t.from, m) && find(m, t.name, idle) != nil && slices.ContainsFunc(t.tools, func(x string) bool { return strings.HasPrefix(tool, x) }) { // vite.config.js is for vitest too
			return t.name
		}
	}
	return ""
}

// partFor looks for settings that need a plugin: "@x/eslint-config/mocha" is
// for eslint-plugin-mocha. If @x/eslint-config doesn't bring that, it takes
// the one of the project.
func (a *analysis) partFor(m *inventory.Manifest, name string, idle map[string]bool) hint {
	for _, s := range shortNames(name) {
		word := strings.TrimPrefix(s.text, "@")
		for _, t := range a.takes {
			if !strings.Contains(t.from, s.tool) || !slices.ContainsFunc(strings.Split(strings.ToLower(t.part), "/"), func(p string) bool { return strings.TrimSuffix(p, path.Ext(p)) == word }) || !a.concerns(t.from, m) {
				continue
			}
			if d := find(m, t.name, idle); d != nil && !brings(d, name) {
				return hint{sure: d.Package != nil, at: Place{t.from, t.line}, on: d.Name, Reason: "%s loads a part of %s that may need it", args: []any{t.from, d.Name}}
			}
		}
	}
	return hint{}
}
