package usage

import (
	"bytes"
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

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

var (
	partDir = regexp.MustCompile(`(?i)(^|/)(components?|ui|hooks|lib|libs|utils?|helpers?|common|shared|widgets|elements|blocks|sections|modals?|icons|effects|providers|contexts?|stores?|services)/`)
	appDir  = regexp.MustCompile(`^(src/)?app/`)
	// loadedDir are folders whose files a framework or a tool finds by itself.
	loadedDir = regexp.MustCompile(`(?i)(^|/)(pages|routes|api|functions|server|cmd|commands|migrations?|seeds?|seeders|plugins|middlewares?|layouts|workers?|tasks|jobs|cron|lambdas?|handlers|controllers|resolvers|entities|models|schemas?|events|listeners|public|static|assets|theme|themes|extensions|scripts?|bin|tools?|config|types|typings|dist|build|out|vendor|[^/]*\.[^/]*|_[^/]*)/`)
	// loadedFile are names with a meaning for a framework.
	loadedFile = regexp.MustCompile(`(?i)^(page|layout|route|loading|error|global-error|not-found|template|default|middleware|proxy|instrumentation|sitemap|robots|manifest|icon|apple-icon|opengraph-image|twitter-image|main|index|app|server|client|entry|setup|worker|sw|service-worker|bootstrap|register|polyfills?|root|cli)(\.|$)|\.(d|config|worker|server|client|entry)\.[a-z]+$`)
	partExt    = map[string]bool{".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true, ".mts": true, ".cts": true, ".vue": true, ".svelte": true}
	// finders load the files of such folders by themselves.
	finders    = []string{"nuxt", "nuxt3", "@nuxt/kit", "unplugin-auto-import", "unplugin-vue-components", "vite-plugin-components", "@vuetify/loader-shared", "ember-source", "ember-cli", "@docusaurus/core", "vitepress", "vuepress", "@redwoodjs/core", "@adonisjs/core", "@strapi/strapi", "gatsby-plugin-mdx", "babel-plugin-import-glob", "require-all", "require-dir", "require-directory", "glob-import", "@wordpress/scripts", "@stencil/core", "sails", "meteor-node-stubs"}
	filePath   = regexp.MustCompile(`[\w$@.+~#-]*(?:[/\\]+[\w$@.+~#-]+)+`)
	splitPath  = regexp.MustCompile(`[/\\]+`)
	namable    = regexp.MustCompile(`^[\w$@.+-]+$`)
	listsFiles = regexp.MustCompile(`^(node:)?fs(/promises)?$|^(fs-extra|glob|globby|fast-glob|tinyglobby|graceful-fs|require-context)$`)
)

// idle finds the packages that only idle files import.
func (a *analysis) idle(ctx context.Context, files []*scanned) error {
	part := map[string]bool{}
	for _, s := range files {
		if s.kind == kindCode && a.isPart(s.file.Path) {
			part[s.file.Path] = true
		}
	}
	type candidate struct {
		use   *Use
		files []string
	}
	var open []candidate
	for _, r := range a.results {
		if r.Computed != nil || r.Gone != nil || r.Manifest.NPM.PublishesCode || slices.ContainsFunc(finders, func(n string) bool { return a.declares(r.Manifest, n) }) {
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
	byName := map[string][]string{}
	for f := range part {
		byName[stem(f)] = append(byName[stem(f)], f)
	}
	users := map[string][]string{}
	used := map[string]bool{}
	// names notes that by names a file, whose path has to fit.
	names := func(by, name string, fits func(target, name string) bool) {
		// "/x.y.js" can mean x.y.js, x.y.js.ts and x.y.ts.
		for name = strings.ToLower(name); ; {
			for _, target := range byName[name] {
				if target != by && fits(strings.ToLower(target), name) && !slices.Contains(users[target], by) {
					users[target] = append(users[target], by)
				}
			}
			i := strings.LastIndexByte(name, '.')
			if i <= 0 {
				return
			}
			name = name[:i]
		}
	}
	anyFile := func(string, string) bool { return true }
	paths := func(by string, data []byte) {
		code := jsimports.Handles(by)
		for _, at := range filePath.FindAllIndex(data, -1) {
			seg := splitPath.Split(strings.ToLower(string(data[at[0]:at[1]])), -1)
			for i := 1; i < len(seg); i++ {
				if byName[seg[i]] == nil && !strings.Contains(seg[i], ".") {
					continue
				}
				prev := seg[i-1]
				switch {
				case prev == "" && at[0] > 0 && data[at[0]-1] == '<': // </label>
				case prev == "" && (at[0] == 0 || strings.IndexByte(" \t\r\n\"'`(=,:;>[{", data[at[0]-1]) >= 0) && !(code && joined(data[:at[0]])):
					// "/label" is a route, or lies at the top
				case (prev == "." || prev == "..") && code:
					// ./label and ../ui/label, seen from this file
					where := strings.ToLower(path.Join(folder(by), path.Join(seg[:i]...)))
					names(by, seg[i], func(target, name string) bool { return folder(target) == strings.TrimPrefix(where, "/") })
				case strings.HasPrefix(prev, "@") && a.locked[prev+"/"+seg[i]] != nil: // a package
				case prev == "" || strings.ContainsAny(prev[:1], ".@~#$") || a.aliases[prev]:
					names(by, seg[i], anyFile)
				default:
					names(by, seg[i], func(target, _ string) bool { return strings.Contains("/"+folder(target)+"/", "/"+prev+"/") })
				}
			}
		}
	}
	var unread bool
	for _, f := range a.t.Files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ext := strings.ToLower(path.Ext(f.Path)); lockFile.MatchString(f.Path) && path.Base(f.Path) != "package.json" || strings.HasSuffix(f.Path, ".map") || ext == ".svg" || ext == ".snap" {
			continue
		}
		data, err := a.t.Read(f.Path)
		if err != nil {
			unread = true
			break
		}
		if isBinary(data) {
			continue
		}
		paths(f.Path, data)
	}
	if unread {
		return nil // it may name any of them
	}
	// import(`./icons/${name}`) and import.meta.glob("./icons/*.tsx")
	for _, s := range files {
		if s.kind == kindConfig && !strings.Contains(s.file.Path, ".storybook/") {
			continue
		}
		folderUsed := func(prefix string) {
			prefix = prefix[:strings.LastIndexByte(prefix, '/')+1]
			dir := strings.Trim(path.Clean("/"+prefix), "/")
			if strings.HasPrefix(prefix, ".") {
				dir = strings.Trim(path.Join(folder(s.file.Path), prefix), "/")
			} else if _, rest, ok := strings.Cut(dir, "/"); ok && strings.ContainsAny(prefix[:1], "@~#$") {
				dir = rest
			}
			for f := range part {
				if dir == "" || strings.HasPrefix(f, dir+"/") || strings.Contains(f, "/"+dir+"/") {
					used[f] = true
				}
			}
		}
		lists := false // it reads folders
		ms, _ := a.owners(s.file.Path)
		for _, i := range s.code.Imports {
			if !strings.Contains(i.Spec, "/") && a.locked[i.Spec] == nil && a.use(ms, i.Spec) == nil { // found through "baseUrl"
				names(s.file.Path, i.Spec, anyFile)
			}
			lists = lists || listsFiles.MatchString(i.Spec)
		}
		for _, l := range s.code.Strings {
			if i := strings.IndexByte(l.Text, '*'); i > 0 && strings.Contains(l.Text[:i], "/") {
				folderUsed(l.Text[:i])
			} else if len(l.Text) < 200 && !strings.ContainsAny(l.Text, " \n") && (lists || strings.HasPrefix(l.Text, "./") || strings.HasPrefix(l.Text, "../")) {
				folderUsed(l.Text + "/") // require.context("./parts")
			}
		}
		for _, u := range s.code.Unresolved {
			if strings.Contains(u.Prefix, "/") {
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

// joined reports whether the text that starts here gets added to another:
// dir + "/label", join(dir, "/label").
func joined(before []byte) bool {
	t := bytes.TrimRight(before, " \t\r\n\"'`")
	return len(t) < len(before) && len(t) > 0 && (t[len(t)-1] == '+' || t[len(t)-1] == ',')
}

// isPart reports whether a file is a shared part that has to be imported.
func (a *analysis) isPart(file string) bool {
	if !partExt[strings.ToLower(path.Ext(file))] || !namable.MatchString(path.Base(file)) || loadedFile.MatchString(path.Base(file)) || !jsimports.Handles(file) {
		return false
	}
	if !partDir.MatchString(file) {
		// Next.js serves only files with certain names in app/, see loadedFile.
		ms, _ := a.owners(file)
		if len(ms) == 0 || !appDir.MatchString(a.below(ms[0], file)) || !a.declares(ms[0], "next") {
			return false
		}
	}
	return !loadedDir.MatchString(folder(file)+"/") && !notShipped.MatchString(file)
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
