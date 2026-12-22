package usage

import (
	"bytes"
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsimports"
)

// Idle files are source files that no other file of the project names. A
// package that only they import is not needed either: a template brought
// forty components along, the project uses ten.
//
// Many files are loaded without anybody naming them: pages, routes, commands,
// migrations. So only files in folders for shared parts are looked at, and a
// file counts as used as soon as any text of the project has its name behind
// a slash.
//
// Code in other folders is only looked at if it exports something, because a
// script that somebody runs doesn't, and any mention of its name in quotes or
// in the documentation counts as a use as well.

var (
	partDir = regexp.MustCompile(`(?i)(^|/)(components?|ui|hooks|lib|libs|utils?|helpers?|common|shared|widgets|elements|blocks|sections|modals?|icons|effects|providers|contexts?|stores?|services)/`)
	appDir  = regexp.MustCompile(`^(src/)?app/`)
	// loadedDir are folders whose files a framework or a tool finds by itself.
	loadedDir = regexp.MustCompile(`(?i)(^|/)(pages|routes|api|functions|server|cmd|commands|migrations?|seeds?|seeders|plugins|middlewares?|layouts|workers?|tasks|jobs|cron|lambdas?|handlers|controllers|resolvers|entities|models|schemas?|events|listeners|public|static|assets|theme|themes|extensions|scripts?|bin|tools?|config|types|typings|dist|build|out|vendor|[^/]*\.[^/]*|_[^/]*)/`)
	// loadedFile are names with a meaning for a framework.
	loadedFile = regexp.MustCompile(`(?i)^(page|layout|route|loading|error|global-error|not-found|template|default|middleware|proxy|instrumentation|sitemap|robots|manifest|icon|apple-icon|opengraph-image|twitter-image|main|index|app|server|client|entry|setup|worker|sw|service-worker|bootstrap|register|polyfills?|root|cli)(\.|$)|\.(d|config|worker|server|client|entry)\.[a-z]+$`)
	partExt    = map[string]bool{".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true, ".mts": true, ".cts": true, ".vue": true, ".svelte": true}
	// conventional are more folders with files that some framework loads. They
	// only count for code outside of partDir, where names say less.
	conventional = regexp.MustCompile(`(?i)(^|/)(convex|trigger|inngest|entrypoints|contents?|background|popup|options|collections|subscribers|workflows|links|params|composables|loaders|stubs|nodes|credentials|webhooks|crons?|queues?|consumers|sagas|seeders?|factories|locales?|i18n|lang|prisma|database|db|infra|terraform|cdk|stacks|e2e|cypress|playwright|examples?|devtools|sanity|studio|templates?|emails?|rules|generated|gen|__[^/]*)/`)
	exports      = regexp.MustCompile(`\bexport\s+(const|let|var|default|async|function|class|abstract|enum|type|interface|declare|\{|\*)|\bmodule\.exports\b|\bexports\.\w+\s*=`)
	// finders load the files of such folders by themselves.
	finders    = []string{"nuxt", "nuxt3", "@nuxt/kit", "unplugin-auto-import", "unplugin-vue-components", "vite-plugin-components", "@vuetify/loader-shared", "ember-source", "ember-cli", "@docusaurus/core", "vitepress", "vuepress", "@redwoodjs/core", "@adonisjs/core", "@strapi/strapi", "gatsby-plugin-mdx", "babel-plugin-import-glob", "require-all", "require-dir", "require-directory", "glob-import", "@wordpress/scripts", "@stencil/core", "sails", "meteor-node-stubs", "wxt", "plasmo", "@medusajs/medusa", "@medusajs/framework", "@keystone-6/core", "expo-router", "vike", "vite-plugin-ssr", "gatsby", "@raycast/api", "node-red", "n8n-workflow", "hardhat", "@tanstack/react-start", "honox"}
	view       = regexp.MustCompile(`\.(vue|svelte)$`)
	namable    = regexp.MustCompile(`^[\w$@.+-]+$`)
	listsFiles = regexp.MustCompile(`^(node:)?fs(/promises)?$|^(fs-extra|glob|globby|fast-glob|tinyglobby|graceful-fs|require-context)$`)
)

// idle finds the packages that only idle files import.
func (a *analysis) idle(ctx context.Context, files []*scanned) error {
	part := map[string]bool{}
	loose := map[string]bool{} // the ones outside of partDir
	for _, s := range files {
		if s.kind != kindCode {
			continue
		}
		if a.isPart(s.file.Path) {
			part[s.file.Path] = true
		} else if a.isLoose(s.file.Path) {
			if data, err := a.source(s.file); err == nil && (exports.Match(data) || view.MatchString(s.file.Path)) && !bytes.HasPrefix(data, []byte("#!")) {
				part[s.file.Path], loose[s.file.Path] = true, true
			}
		}
	}
	type candidate struct {
		use   *Use
		files []string
	}
	var open []candidate
	for _, r := range a.results {
		// A bundler doesn't pack what a computed name means, and code that a
		// tool makes hardly ever imports the parts of the project.
		if r.Computed != nil && r.Bundler == "" || r.Gone != nil && !r.Gone.Maybe || r.Manifest.NPM.PublishesCode && !r.Manifest.NPM.Closed || slices.ContainsFunc(finders, func(n string) bool { return a.declares(r.Manifest, n) }) {
			continue
		}
		for _, u := range r.Uses {
			if len(u.Code)+len(u.Types) == 0 || len(u.Tests)+len(u.Other) > 0 || len(u.Code) >= maxPlaces || len(u.Types) >= maxPlaces || len(u.Mentions) >= maxPlaces {
				continue
			}
			c := candidate{use: u}
			for _, p := range slices.Concat(u.Code, u.Types, u.Mentions) {
				if !part[p.File] {
					c.files = nil
					break
				}
				if !slices.Contains(c.files, p.File) {
					c.files = append(c.files, p.File)
				}
			}
			if len(c.files) > 0 {
				open = append(open, c)
			}
		}
	}
	if len(open) == 0 {
		return nil
	}

	// Who names whom?
	byName := map[string][]spot{}
	owner := map[string]*inventory.Manifest{}
	for f := range part {
		if ms, _ := a.owners(f); len(ms) > 0 {
			owner[f] = ms[0]
		}
		for _, x := range spots(f) {
			byName[x.name] = append(byName[x.name], x)
		}
	}
	users := map[string][]string{}
	used := map[string]bool{}
	// find looks for the files that a name can mean, whose path has to fit.
	find := func(by, name string, fits func(x spot) bool, note func(file string)) {
		// "/x.y.js" can mean x.y.js, x.y.js.ts and x.y.ts.
		for name = strings.ToLower(name); ; {
			for _, x := range byName[name] {
				if x.file != by && fits(x) {
					note(x.file)
				}
			}
			i := strings.LastIndexByte(name, '.')
			if i <= 0 {
				return
			}
			name = name[:i]
		}
	}
	// known: some name of a file starts like this one, up to a dot.
	known := func(name []byte) bool {
		for {
			if byName[string(name)] != nil {
				return true
			}
			i := bytes.LastIndexByte(name, '.')
			if i <= 0 {
				return false
			}
			name = name[:i]
		}
	}
	// paths returns the files that a text names.
	paths := func(by string, data []byte) map[string]bool {
		named := map[string]bool{}
		names := func(by, name string, fits func(x spot) bool) {
			find(by, name, fits, func(file string) { named[file] = true })
		}
		code, docs := jsimports.Handles(by), a.kindOf(by) == kindDocs
		var mine *inventory.Manifest
		if ms, _ := a.owners(by); len(ms) > 0 {
			mine = ms[0]
		}
		// near: "@/x" of one package doesn't mean a file of another one.
		near := func(x spot, alias string) bool {
			o := owner[x.file]
			return mine == nil || o == nil || above(mine, o) || above(o, mine) || slices.Contains(a.outward[mine][alias], o) || a.links[mine][o]
		}
		var fences []int
		if docs {
			for _, at := range fence.FindAllIndex(data, -1) {
				fences = append(fences, at[0])
			}
		}
		var low []byte
		pathsIn(data, func(from, to int) {
			at, raw := [2]int{from, to}, data[from:to]
			low = low[:0]
			any, start := false, 0
			for i, c := range raw {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				low = append(low, c)
				if pathByte[c] == 2 {
					any, start = any || start > 0 && known(low[start:i]), i+1
				}
			}
			if !any && !known(low[start:]) {
				return // nothing that has a name here
			}
			first := 1
			if bytes.HasPrefix(raw, []byte("//")) {
				if at[0] > 0 && data[at[0]-1] == ':' {
					return // an address
				}
				first = 2 // a comment
			}
			listed := false // in the documentation, but neither run nor imported
			if docs {
				before := string(data[max(0, at[0]-12):at[0]])
				if n, _ := slices.BinarySearch(fences, at[0]); n%2 == 1 && byImport.MatchString(before) {
					return // a sample
				}
				listed = !strings.ContainsAny(before[max(0, len(before)-1):], "\"'`") && !byHandRun.MatchString(before)
			}
			seg := steps(string(low))
			for i := first; i < len(seg); i++ {
				if byName[seg[i]] == nil && !strings.Contains(seg[i], ".") {
					continue
				}
				prev := seg[i-1]
				// Seen from this file, if the path is relative.
				where := strings.TrimPrefix(strings.ToLower(path.Join(folder(by), path.Join(seg[:i]...))), "/")
				local := slices.Contains([]string{"@", "~", "#", ".", "..", "src"}, seg[0]) || a.outward[mine][seg[0]] != nil
				ok := func(x spot) bool {
					return (!local || near(x, seg[0]) || x.dir == where) && (!listed || loose[x.file]) && (!x.whole || i == len(seg)-1)
				}
				switch {
				case prev == "" && at[0] > 0 && data[at[0]-1] == '<': // </label>
				case prev == "" && at[0] > 0 && data[at[0]-1] == ']' && at[1] < len(data) && data[at[1]] == ':': // [&]/label:p-1
				case prev == "" && (at[0] == 0 || strings.IndexByte(" \t\r\n\"'`(=,:;>[{", data[at[0]-1]) >= 0) && !(code && joined(data[:at[0]])):
					// "/label" is a route, or lies at the top
				case (prev == "." || prev == "..") && code:
					names(by, seg[i], func(x spot) bool { return x.dir == where && ok(x) })
				case strings.HasPrefix(prev, "@") && a.locked[prev+"/"+seg[i]] != nil: // a package
				case prev == "" || strings.ContainsAny(prev[:1], ".@~#$") || a.aliases[prev]:
					names(by, seg[i], ok)
				default:
					names(by, seg[i], func(x spot) bool { return ok(x) && strings.Contains("/"+x.dir+"/", "/"+prev+"/") })
				}
			}
		})
		if len(loose) > 0 {
			quotedWords(data, func(w string) {
				if byName[strings.ToLower(w)] != nil || strings.Contains(w, ".") {
					names(by, w, func(x spot) bool { return loose[x.file] && x.name != "index" && near(x, "") })
				}
			})
		}
		return named
	}
	var unread atomic.Bool
	found := make([]map[string]bool, len(a.t.Files))
	err := each(ctx, len(found), func(i int) {
		f := a.t.Files[i]
		if ext := strings.ToLower(path.Ext(f.Path)); lockFile.MatchString(f.Path) && path.Base(f.Path) != "package.json" || strings.HasSuffix(f.Path, ".map") || ext == ".svg" || ext == ".snap" {
			return
		}
		data, err := a.read(f.Path)
		if err != nil {
			unread.Store(true)
		} else if !isBinary(data) {
			found[i] = paths(f.Path, data)
		}
	})
	if err != nil || unread.Load() {
		return err // a file that can't be read may name any of them
	}
	for i, named := range found {
		for file := range named {
			users[file] = append(users[file], a.t.Files[i].Path)
		}
	}
	inFolder := byFolder(part)
	whole := map[string]bool{} // folders all of whose files are in use
	// import(`./icons/${name}`) and import.meta.glob("./icons/*.tsx")
	for _, s := range files {
		if s.kind == kindConfig && !strings.Contains(s.file.Path, ".storybook/") {
			continue
		}
		folderUsed := func(prefix string) {
			prefix = prefix[:strings.LastIndexByte(prefix, '/')+1]
			if strings.Trim(prefix, "/ ") == "" {
				return // no folder, but a comment or a route
			}
			dir := strings.Trim(path.Clean("/"+prefix), "/")
			if strings.HasPrefix(prefix, ".") {
				dir = strings.Trim(path.Join(folder(s.file.Path), prefix), "/")
			} else if _, rest, ok := strings.Cut(dir, "/"); ok && strings.ContainsAny(prefix[:1], "@~#$") {
				dir = rest
			}
			if whole[dir] {
				return
			}
			whole[dir] = true
			if dir == "" {
				for f := range part {
					used[f] = true
				}
			}
			for _, f := range inFolder[dir] {
				used[f] = true
			}
		}
		lists := false // it reads folders
		ms, _ := a.owners(s.file.Path)
		for _, i := range s.code.Imports {
			if !strings.Contains(i.Spec, "/") && a.locked[i.Spec] == nil && a.use(ms, i.Spec) == nil { // found through "baseUrl"
				find(s.file.Path, i.Spec, func(spot) bool { return true }, func(file string) { users[file] = append(users[file], s.file.Path) })
			}
			lists = lists || listsFiles.MatchString(i.Spec)
		}
		var lines []string // of a file that puts paths together
		if lists {
			if data, err := a.source(s.file); err == nil {
				lines = strings.Split(string(data), "\n")
			}
		}
		for i := 0; i < len(s.code.Strings); i++ {
			l := s.code.Strings[i]
			if star := strings.IndexByte(l.Text, '*'); star > 0 && strings.Contains(l.Text[:star], "/") {
				folderUsed(l.Text[:star])
			} else if len(l.Text) < 200 && !strings.ContainsAny(l.Text, " \n") && (lists || strings.HasPrefix(l.Text, "./") || strings.HasPrefix(l.Text, "../")) {
				dir := l.Text
				if l.Line > 0 && l.Line <= len(lines) && joins.MatchString(lines[l.Line-1]) {
					for i+1 < len(s.code.Strings) && s.code.Strings[i+1].Line == l.Line { // join(root, "src", "parts")
						i++
						dir += "/" + s.code.Strings[i].Text
					}
				}
				if lists && strings.Trim(dir, "./") == "" && !(l.Line > 0 && l.Line <= len(lines) && readsDir.MatchString(lines[l.Line-1])) {
					continue // the way to a file, or to the root
				}
				folderUsed(dir + "/") // require.context("./parts")
			}
		}
		for _, u := range s.code.Unresolved {
			if strings.Contains(u.Prefix, "/") && !(lists && strings.Trim(u.Prefix, "./") == "") {
				folderUsed(u.Prefix)
			}
		}
	}
	// A file is idle if only idle files name it. Start with all, and take
	// away what is used until nothing changes.
	for changed := true; changed; {
		changed = false
		for f := range part {
			if used[f] {
				continue
			}
			for _, by := range users[f] {
				if !part[by] || used[by] {
					used[f], changed = true, true
					break
				}
			}
		}
	}
	for _, c := range open {
		if !slices.ContainsFunc(c.files, func(f string) bool { return used[f] }) {
			slices.Sort(c.files)
			c.use.Idle = c.files
		}
	}
	// What only such a package needs is as idle as that one.
	for _, r := range a.results {
		for changed := true; changed; {
			changed = false
			idle := map[string]bool{}
			for name, u := range r.Uses {
				idle[name] = len(u.Idle) > 0 || u.Verdict == Unused || u.Verdict == ProbablyUnused
			}
			needed, _ := a.peers(r.Manifest, idle)
			for name, u := range r.Uses {
				on := r.Uses[u.on]
				if u.Leans == LeansPeer && len(u.Idle) == 0 && on != nil && len(on.Idle) > 0 && needed[name] == "" && needed[u.Dep.Real] == "" {
					u.Idle, changed = on.Idle, true
				}
			}
		}
	}
	return nil
}

// spot is a place at which a file can be named: x/index.ts is x/index and x.
type spot struct {
	file, dir, name string
	whole           bool // name is the folder
}

func spots(file string) []spot {
	low := strings.ToLower(file)
	out := []spot{{file, folder(low), stem(low), false}}
	if stem(low) == "index" && folder(low) != "" {
		out = append(out, spot{file, folder(folder(low)), path.Base(folder(low)), true})
	}
	return out
}

var (
	readsDir = regexp.MustCompile(`(?i)(dir|glob|context|walk)\w*\(`)
	joins    = regexp.MustCompile(`\b(join|resolve)\([^()]*(,\s*["'][^"',]*["']){2,}\s*\)`)
	fence    = regexp.MustCompile("(?m)^[ \t]*(```|~~~)")
	byImport = regexp.MustCompile(`(from|import|require\()\s*["']$`)
)

var byHandRun = regexp.MustCompile(`\b(node|tsx|bun|ts-node|deno run|python|sh)\s+(\./)?$`)

// quotedWords calls f for every word that stands alone in quotes.
func quotedWords(data []byte, f func(string)) {
	for i := 0; i < len(data); i++ {
		if c := data[i]; c != '"' && c != '\'' && c != '`' {
			continue
		}
		j := i + 1
		for j < len(data) && isWordByte(data[j]) && data[j] != '/' {
			j++
		}
		if j > i+1 && j < len(data) && data[j] == data[i] {
			f(string(data[i+1 : j]))
			i = j - 1
		}
	}
}

// joined reports whether the text that starts here gets added to another:
// dir + "/label", join(dir, "/label").
func joined(before []byte) bool {
	t := bytes.TrimRight(before, " \t\r\n\"'`")
	return len(t) < len(before) && len(t) > 0 && (t[len(t)-1] == '+' || t[len(t)-1] == ',')
}

// isPart reports whether a file is a shared part that has to be imported.
func (a *analysis) isPart(file string) bool {
	if !imported(file) {
		return false
	}
	if !partDir.MatchString(file) {
		// Next.js serves only files with certain names in app/, see loadedFile.
		ms, _ := a.owners(file)
		if len(ms) == 0 || !appDir.MatchString(a.below(ms[0], file)) || !a.declares(ms[0], "next") {
			return false
		}
	}
	if ms, _ := a.owners(file); len(ms) > 0 && ms[0].Dir != "" { // an example with a package.json is an app
		file = a.below(ms[0], file)
	}
	return !loadedDir.MatchString(folder(file)+"/") && !notShipped.MatchString(file)
}

// imported reports whether a file has a name that says nothing to a framework.
func imported(file string) bool {
	base := path.Base(file)
	if !partExt[strings.ToLower(path.Ext(file))] || !namable.MatchString(base) || !jsimports.Handles(file) {
		return false
	}
	if stem(file) == "index" { // the index of a folder of parts, not of all code
		return folder(folder(file)) != "" && !rootDir.MatchString(path.Base(folder(file)))
	}
	return !loadedFile.MatchString(base)
}

var rootDir = regexp.MustCompile(`(?i)^(src|lib|app|apps|client|server|web|frontend|backend|main|preload|renderer|electron|functions|packages?|core|shared|common)$`)

// isLoose reports whether a file in any other folder is one that has to be
// imported, as long as nothing says otherwise.
func (a *analysis) isLoose(file string) bool {
	ms, example := a.owners(file)
	if len(ms) == 0 || example || !imported(file) {
		return false
	}
	dir := a.below(ms[0], folder(file)+"/")
	return dir != "" && dir != "/" && dir != "src/" && !loadedDir.MatchString(dir) && !conventional.MatchString(dir) && !notShipped.MatchString(dir) && !vagueDir.MatchString(dir)
}

func (a *analysis) declares(m *inventory.Manifest, name string) bool {
	for ; m != nil; m = m.Parent {
		if m.Find(name) != nil {
			return true
		}
	}
	return false
}

func stem(file string) string {
	base := strings.ToLower(path.Base(file))
	return strings.TrimSuffix(base, path.Ext(base))
}
