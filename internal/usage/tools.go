package usage

import (
	"cmp"
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsimports"
	"github.com/Aycan214/packgo/internal/jsontree"
)

// knownBins are the commands of common packages, for when neither the lock
// file nor the registry says so.
var knownBins = map[string][]string{
	"typescript": {"tsc", "tsserver"}, "@angular/cli": {"ng"}, "@nestjs/cli": {"nest"}, "webpack-cli": {"webpack-cli", "webpack"}, "webpack-dev-server": {"webpack-dev-server"},
	"@vue/cli-service": {"vue-cli-service"}, "npm-run-all": {"npm-run-all", "run-s", "run-p"}, "npm-run-all2": {"npm-run-all", "run-s", "run-p", "npm-run-all2"}, "cross-env": {"cross-env", "cross-env-shell"},
	"@babel/cli": {"babel", "babel-external-helpers"}, "@babel/node": {"babel-node"}, "npm-check-updates": {"ncu", "npm-check-updates"}, "@changesets/cli": {"changeset"},
	"@biomejs/biome": {"biome"}, "@playwright/test": {"playwright"}, "firebase-tools": {"firebase"}, "aws-cdk": {"cdk"}, "@commitlint/cli": {"commitlint"}, "dotenv-cli": {"dotenv"},
	"@graphql-codegen/cli": {"graphql-codegen", "gql-gen", "graphql-code-generator"}, "ts-node": {"ts-node", "ts-node-esm", "ts-script", "ts-node-script"}, "@sveltejs/kit": {"svelte-kit"}, "sass": {"sass"}, "node-sass": {"node-sass"},
	"concurrently": {"concurrently", "conc"}, "babel-cli": {"babel", "babel-node"}, "@ionic/cli": {"ionic"}, "@capacitor/cli": {"cap", "capacitor"}, "@swc/cli": {"swc", "spack"}, "@storybook/cli": {"sb", "storybook"}, "start-server-and-test": {"start-server-and-test", "start-test", "server-test"},
	"@openapitools/openapi-generator-cli": {"openapi-generator-cli"}, "@microsoft/api-extractor": {"api-extractor"}, "all-contributors-cli": {"all-contributors"}, "nx": {"nx"}, "@nx/cli": {"nx"}, "@nrwl/cli": {"nx"}, "react-scripts": {"react-scripts"},
	"commitizen": {"commitizen", "cz", "git-cz"}, "grunt-cli": {"grunt"}, "gulp-cli": {"gulp"}, "tailwindcss": {"tailwind", "tailwindcss"}, "@tailwindcss/cli": {"tailwindcss"}, "postcss-cli": {"postcss"}, "vue-tsc": {"vue-tsc"}, "@arethetypeswrong/cli": {"attw"}, "wrangler": {"wrangler", "wrangler2"}, "semantic-release": {"semantic-release"}, "rimraf": {"rimraf"}, "prettier": {"prettier"}, "eslint": {"eslint"}, "nodemon": {"nodemon"}, "tsx": {"tsx"}, "serve": {"serve"}, "http-server": {"http-server"}, "knip": {"knip"}, "depcheck": {"depcheck"}, "madge": {"madge"}, "drizzle-kit": {"drizzle-kit"}, "prisma": {"prisma"}, "plop": {"plop"}, "np": {"np"}, "shx": {"shx"},
}

// toolOfKey maps a key of package.json to the tool it configures.
var toolOfKey = map[string]string{"eslintConfig": "eslint", "eslintIgnore": "eslint", "prettier": "prettier", "commitlint": "@commitlint/cli", "nodemonConfig": "nodemon", "config": "", "release": "semantic-release", "build": "electron-builder", "c8": "c8", "tsd": "tsd", "size-limit": "size-limit", "bundlewatch": "bundlewatch", "babelMacros": "babel-plugin-macros", "msw": "msw", "prisma": "prisma", "typedocOptions": "typedoc", "xo": "xo", "ava": "ava", "tap": "tap", "standard": "standard", "vsce": "@vscode/vsce"}

// bundlers pack an app's code with its dependencies, so where a package is
// declared makes no difference at run time.
var bundlers = map[string]bool{"webpack": true, "vite": true, "rollup": true, "rolldown": true, "esbuild": true, "parcel": true, "parcel-bundler": true, "next": true, "nuxt": true, "nuxt3": true, "astro": true, "@sveltejs/kit": true, "@angular/cli": true, "@angular/build": true, "tsup": true, "tsdown": true, "react-scripts": true, "gatsby": true, "expo": true, "react-native": true, "metro": true, "@vercel/ncc": true, "@remix-run/dev": true, "@react-router/dev": true, "@vue/cli-service": true, "electron-vite": true, "@rspack/core": true, "@rsbuild/core": true, "rspack": true, "microbundle": true, "unbuild": true, "bunchee": true, "browserify": true, "snowpack": true, "@docusaurus/core": true, "vitepress": true, "vuepress": true, "@ionic/angular": true, "laravel-mix": true, "@wordpress/scripts": true, "wrangler": true, "serverless-esbuild": true, "@solidjs/start": true, "vinxi": true, "quasar": true, "@quasar/app-vite": true, "ember-cli": true, "plasmo": true, "wxt": true, "@parcel/core": true, "pkgroll": true, "tsdx": true, "aegir": true, "bun-types": false}

type short struct{ text, tool string }

var shortPrefixes = []struct{ prefix, tool string }{
	{"eslint-plugin-", "eslint"}, {"eslint-config-", "eslint"}, {"eslint-import-resolver-", "eslint"}, {"eslint-formatter-", "eslint"}, {"oxlint-plugin-", "oxlint"},
	{"babel-plugin-", "babel"}, {"babel-preset-", "babel"}, {"jest-environment-", "jest"}, {"jest-runner-", "jest"}, {"jest-watch-", "jest"}, {"jest-", "jest"},
	{"karma-", "karma"}, {"stylelint-", "stylelint"}, {"commitlint-config-", "commitlint"}, {"remark-", "remark"}, {"rehype-", "remark"}, {"gatsby-", "gatsby"}, {"textlint-rule-", "textlint"}, {"posthtml-", "posthtml"}, {"metalsmith-", "metalsmith"}, {"tslint-", "tslint"}, {"cspell-", "cspell"}, {"typedoc-plugin-", "typedoc"}, {"markdownlint-", "markdownlint"}, {"swagger-", "swagger"}, {"verdaccio-", "verdaccio"},
}

// shortNames are the forms under which a tool's settings may name a package:
// "react" for eslint-plugin-react, "@babel/env" for @babel/preset-env.
func shortNames(name string) []short {
	var out []short
	scope, rest, scoped := strings.Cut(name, "/")
	if !scoped {
		for _, p := range shortPrefixes {
			if s, ok := strings.CutPrefix(name, p.prefix); ok && s != "" {
				out = append(out, short{s, p.tool})
			}
		}
		return out
	}
	switch {
	case scope == "@babel" || scope == "@emotion" || strings.HasPrefix(rest, "babel-"):
		for _, p := range []string{"plugin-", "preset-", "babel-plugin-", "babel-preset-", "babel-"} {
			if s, ok := strings.CutPrefix(rest, p); ok {
				out = append(out, short{scope + "/" + s, "babel"})
			}
		}
		if rest == "babel-plugin" || rest == "babel-preset" {
			out = append(out, short{scope, "babel"})
		}
	case rest == "eslint-plugin" || rest == "eslint-config":
		out = append(out, short{scope, "eslint"})
	case strings.HasPrefix(rest, "eslint-plugin-"), strings.HasPrefix(rest, "eslint-config-"):
		out = append(out, short{scope + "/" + rest[len("eslint-plugin-"):], "eslint"})
	case scope == "@types":
		out = append(out, short{rest, "tsconfig"})
	case scope == "@vitest" && strings.HasPrefix(rest, "coverage-"):
		out = append(out, short{rest[len("coverage-"):], "vite"})
	case scope == "@vitest":
		out = append(out, short{rest, "vite"})
	case scope == "@commitlint" && strings.HasPrefix(rest, "config-"):
		out = append(out, short{"@commitlint/" + rest[len("config-"):], "commitlint"})
	}
	return out
}

// pins are packages of data that people list to give the tools which bring
// them along a newer copy. browserslist asks for exactly that.
var pins = map[string]bool{"baseline-browser-mapping": true, "caniuse-lite": true, "electron-to-chromium": true, "node-releases": true}

// byHand are commands that people type themselves, wherever they are listed.
var byHand = map[string]bool{"nodemon": true, "pm2": true, "forever": true, "ts-node": true, "ts-node-dev": true, "tsx": true, "concurrently": true, "prisma": true, "typescript": true, "eslint": true, "prettier": true, "sequelize-cli": true, "knex": true, "serve": true, "http-server": true, "json-server": true, "live-server": true, "vercel": true, "netlify-cli": true, "firebase-tools": true, "wrangler": true, "drizzle-kit": true, "typeorm": true, "npm-check-updates": true, "eas-cli": true, "supabase": true}

// configOf maps the name of a settings file to its tool. Having the file is
// a use: editors run these tools without any script.
var configOf = []struct {
	file *regexp.Regexp
	tool []string
}{
	{regexp.MustCompile(`(^|/)(\.eslintrc|eslint\.config\.|\.eslintignore)`), []string{"eslint"}},
	{regexp.MustCompile(`(^|/)(\.oxlintrc|oxlint\.config\.)`), []string{"oxlint"}},
	{regexp.MustCompile(`(^|/)(\.prettierrc|prettier\.config\.|\.prettierignore)`), []string{"prettier"}},
	{regexp.MustCompile(`(^|/)(\.stylelintrc|stylelint\.config\.)`), []string{"stylelint"}},
	{regexp.MustCompile(`(^|/)(\.babelrc|babel\.config\.)`), []string{"@babel/core", "babel-core"}},
	{regexp.MustCompile(`(^|/)jest\.config\.`), []string{"jest"}},
	{regexp.MustCompile(`(^|/)vitest\.(config|workspace)\.`), []string{"vitest"}},
	{regexp.MustCompile(`(^|/)\.mocharc`), []string{"mocha"}},
	{regexp.MustCompile(`(^|/)\.nycrc`), []string{"nyc"}},
	{regexp.MustCompile(`(^|/)\.c8rc`), []string{"c8"}},
	{regexp.MustCompile(`(^|/)postcss\.config\.|(^|/)\.postcssrc`), []string{"postcss"}},
	{regexp.MustCompile(`(^|/)tailwind\.config\.`), []string{"tailwindcss"}},
	{regexp.MustCompile(`(^|/)\.husky/`), []string{"husky"}},
	{regexp.MustCompile(`(^|/)(\.lintstagedrc|lint-staged\.config\.)`), []string{"lint-staged"}},
	{regexp.MustCompile(`(^|/)(\.commitlintrc|commitlint\.config\.)`), []string{"@commitlint/cli"}},
	{regexp.MustCompile(`(^|/)\.releaserc|(^|/)release\.config\.`), []string{"semantic-release"}},
	{regexp.MustCompile(`(^|/)\.release-it`), []string{"release-it"}},
	{regexp.MustCompile(`(^|/)nodemon\.json$`), []string{"nodemon"}},
	{regexp.MustCompile(`(^|/)webpack\.[^/]*\.?[jt]s$`), []string{"webpack"}},
	{regexp.MustCompile(`(^|/)vite\.config\.`), []string{"vite"}},
	{regexp.MustCompile(`(^|/)rollup\.config\.`), []string{"rollup"}},
	{regexp.MustCompile(`(?i)(^|/)gulpfile\.`), []string{"gulp"}},
	{regexp.MustCompile(`(?i)(^|/)gruntfile\.`), []string{"grunt"}},
	{regexp.MustCompile(`(^|/)karma\.conf\.`), []string{"karma"}},
	{regexp.MustCompile(`(^|/)playwright\.config\.`), []string{"@playwright/test"}},
	{regexp.MustCompile(`(^|/)cypress\.config\.|(^|/)cypress\.json$`), []string{"cypress"}},
	{regexp.MustCompile(`(^|/)\.storybook/`), []string{"storybook"}},
	{regexp.MustCompile(`(^|/)biome\.jsonc?$`), []string{"@biomejs/biome"}},
	{regexp.MustCompile(`(^|/)turbo\.json$`), []string{"turbo"}},
	{regexp.MustCompile(`(^|/)nx\.json$`), []string{"nx"}},
	{regexp.MustCompile(`(^|/)lerna\.json$`), []string{"lerna", "@lerna-lite/cli"}},
	{regexp.MustCompile(`(^|/)knip\.(json|ts|js)`), []string{"knip"}},
	{regexp.MustCompile(`(^|/)\.changeset/`), []string{"@changesets/cli"}},
	{regexp.MustCompile(`(^|/)patches/[^/]+\.patch$`), []string{"patch-package"}},
	{regexp.MustCompile(`\.prisma$`), []string{"prisma", "@prisma/client"}},
	{regexp.MustCompile(`(^|/)\.markdownlint`), []string{"markdownlint-cli", "markdownlint-cli2", "markdownlint"}},
	{regexp.MustCompile(`(^|/)angular\.json$`), []string{"@angular/cli", "@angular/core"}},
	{regexp.MustCompile(`(^|/)tslint\.json$`), []string{"tslint"}},
	{regexp.MustCompile(`(^|/)typedoc\.json$`), []string{"typedoc"}},
	{regexp.MustCompile(`(^|/)\.size-limit`), []string{"size-limit"}},
	{regexp.MustCompile(`(^|/)commitlint`), []string{"@commitlint/cli"}},
	{regexp.MustCompile(`(^|/)firebase\.json$`), []string{"firebase-tools"}},
	{regexp.MustCompile(`(^|/)wrangler\.(toml|jsonc?)$`), []string{"wrangler"}},
	{regexp.MustCompile(`\.(ts|tsx|mts|cts)$|(^|/)tsconfig[^/]*\.json$`), []string{"typescript"}},
	{regexp.MustCompile(`\.(scss|sass)$`), []string{"sass", "node-sass", "sass-embedded"}},
	{regexp.MustCompile(`\.less$`), []string{"less"}},
	{regexp.MustCompile(`\.styl$`), []string{"stylus"}},
	{regexp.MustCompile(`\.pug$`), []string{"pug", "jade"}},
	{regexp.MustCompile(`\.ejs$`), []string{"ejs"}},
	{regexp.MustCompile(`\.hbs$|\.handlebars$`), []string{"hbs", "handlebars"}},
	{regexp.MustCompile(`\.graphql$|\.gql$`), []string{"graphql"}},
	{regexp.MustCompile(`(^|/)(\.graphqlrc|graphql\.config|codegen)\.[a-z]+$`), []string{"@graphql-codegen/cli"}},
	{regexp.MustCompile(`\.vue$`), []string{"vue"}},
	{regexp.MustCompile(`\.svelte$`), []string{"svelte"}},
	{regexp.MustCompile(`\.coffee$`), []string{"coffeescript", "coffee-script"}},
	{regexp.MustCompile(`(^|/)app\.json$`), []string{"expo"}},
}

// readsTS are the packages with which a tool reads its settings if they are
// written in TypeScript. It takes the first one that is there.
var readsTS = []struct {
	file *regexp.Regexp
	by   []string
}{
	{regexp.MustCompile(`(^|/)jest\.config\.[cm]?ts$`), []string{"ts-node", "esbuild-register"}},
	{regexp.MustCompile(`(?i)(^|/)(webpack\.[^/]*|gulpfile|karma\.conf|wdio\.[^/]*|knexfile|gruntfile)\.[cm]?ts$`), []string{"ts-node", "tsx", "jiti", "@swc-node/register", "@swc/register", "esbuild-register", "sucrase", "@babel/register"}},
	{regexp.MustCompile(`(^|/)(eslint|postcss)\.config\.[cm]?ts$`), []string{"jiti", "tsx"}},
}

type toolFile struct {
	path  string
	tools []string
	jsx   bool
}

// toolsOf returns the tools whose settings a file holds. dirs remembers the
// answers for folders. No pattern looks at more than a file and its folder at
// once, so both can be asked apart, which spares most of the work.
func toolsOf(file string, dirs *sync.Map) []string {
	rows := func(p string) (out uint64) {
		for i, c := range configOf {
			if c.file.MatchString(p) {
				out |= 1 << i
			}
		}
		return out
	}
	dir := folder(file)
	var hit uint64
	if dir != "" {
		if x, ok := dirs.Load(dir); ok {
			hit = x.(uint64)
		} else {
			hit = rows(dir + "/")
			dirs.Store(dir, hit)
		}
		file = path.Join(path.Base(dir), path.Base(file))
	}
	hit |= rows(file)
	var out []string
	for i, c := range configOf {
		if hit&(1<<i) != 0 {
			out = append(out, c.tool...)
		}
	}
	return out
}

// toolFiles lists the files whose name alone shows that a tool is in use.
func (a *analysis) toolFiles(files []*scanned) []toolFile {
	blank := map[string]bool{}
	for _, s := range files {
		blank[s.file.Path] = s.blank && s.kind == kindConfig
	}
	all := make([]toolFile, len(a.t.Files))
	var dirs sync.Map
	_ = each(context.Background(), len(all), func(i int) {
		f := a.t.Files[i]
		if blank[f.Path] {
			return
		}
		x := toolFile{path: f.Path, tools: toolsOf(f.Path, &dirs)}
		if e := path.Ext(f.Path); e == ".jsx" || e == ".tsx" {
			x.jsx = true
		}
		all[i] = x
	})
	return slices.DeleteFunc(all, func(x toolFile) bool { return !x.jsx && len(x.tools) == 0 })
}

// closer reports whether a package between a file and m lists the tool too.
// The settings are for that one.
func (a *analysis) closer(file string, m *inventory.Manifest, tool string) bool {
	ms, _ := a.owners(file)
	for _, x := range ms {
		if x == m {
			break
		}
		if x.Find(tool) != nil {
			return true
		}
	}
	return false
}

// implied marks packages that another tool, file or package needs.
func (a *analysis) implied(r *Result, files []toolFile) {
	m := r.Manifest
	settle := func(name string, p Place, why string) {
		if u := r.Uses[name]; u != nil {
			u.other(p, why)
		}
	}
	jsx := false
	for _, f := range files {
		if m.Dir != "" && !strings.HasPrefix(f.path, m.Dir+"/") {
			continue
		}
		for _, tool := range f.tools {
			if u := r.Uses[tool]; u != nil && len(u.Other) == 0 && !a.closer(f.path, m, tool) {
				u.other(Place{File: f.path}, "file")
			}
		}
		for _, x := range readsTS {
			if !x.file.MatchString(f.path) {
				continue
			}
			for _, by := range x.by {
				if r.Uses[by] != nil {
					settle(by, Place{File: f.path}, "file")
					break
				}
			}
		}
		if f.jsx && !jsx {
			jsx = true
			settle("react", Place{File: f.path}, "jsx")
		}
	}
	for _, u := range r.Uses {
		if len(u.Code)+len(u.Types)+len(u.Tests)+len(u.Other) > 0 {
			continue
		}
		if h := a.loaded(m, u, nil); h.sure && h.on == "" {
			u.other(h.at, "setting")
		}
	}
	// "bundledDependencies" ships a package on purpose.
	for _, n := range m.NPM.Bundled {
		settle(n, Place{File: m.Path}, "bundled")
	}
	for _, o := range m.NPM.Overrides {
		settle(o.Name, Place{File: m.Path, Line: o.Line}, "override")
	}
	if u := r.Uses["@types/node"]; u != nil && r.Sources > 0 {
		u.other(Place{File: m.Path, Line: u.Dep.Line}, "types:node")
	}
	a.leaning(r, nil)
}

// leaning marks the packages without a use of their own that others lean on:
// one asks its user to install them (a peer), or they hold the types of
// another. Packages in idle don't count, because nothing uses them either.
func (a *analysis) leaning(r *Result, idle map[string]bool) {
	needed, possible := a.peers(r.Manifest, idle)
	for name, u := range r.Uses {
		if u.Leans == "" && len(u.Code)+len(u.Types)+len(u.Tests)+len(u.Other) > 0 {
			continue
		}
		u.Leans, u.on = "", ""
		by := func(m map[string]string) string { return cmp.Or(m[name], m[u.Dep.Real]) }
		h := a.loaded(r.Manifest, u, idle)
		u.may, u.mayArgs = h.Reason, h.args
		if p := by(needed); p != "" {
			u.Leans, u.on = LeansPeer, p
		} else if h.sure && h.on != "" {
			u.Leans, u.on = LeansPeer, h.on
		} else if t := typesOf(name); t != "" && a.typesNeeded(r, u, t, idle) {
			u.Leans, u.on = LeansTypes, t
		} else if p := by(possible); p != "" {
			u.Leans, u.on = LeansOptional, p
		}
	}
}

// typesOf returns the package that an @types package describes.
func typesOf(name string) string {
	base, ok := strings.CutPrefix(name, "@types/")
	if !ok {
		return ""
	}
	if scope, rest, ok := strings.Cut(base, "__"); ok {
		return "@" + scope + "/" + rest
	}
	return base
}

// typesNeeded reports whether the project has the package that u holds the
// types of, and that one has none itself.
func (a *analysis) typesNeeded(r *Result, u *Use, real string, idle map[string]bool) bool {
	for m := r.Manifest; m != nil; m = m.Parent {
		d := m.Find(real)
		if d == nil || m == r.Manifest && idle[real] {
			continue
		}
		return !a.typed(u.Dep, d) && !a.stub(u.Dep)
	}
	return false
}

// peers collects what the installed packages expect to find: needed is what
// they require, possible what they can use if it is there.
func (a *analysis) peers(m *inventory.Manifest, idle map[string]bool) (needed, possible map[string]string) {
	needed, possible = map[string]string{}, map[string]string{}
	seen := map[*inventory.Package]bool{}
	var walk func(p *inventory.Package, from *inventory.Manifest)
	walk = func(p *inventory.Package, from *inventory.Manifest) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		for _, n := range p.Peers {
			if needed[n] == "" && n != p.Name && !hasOwn(from, m, n) {
				needed[n] = p.Name
			}
		}
		for _, n := range p.OptionalPeers {
			if possible[n] == "" && n != p.Name && !hasOwn(from, m, n) {
				possible[n] = p.Name
			}
		}
		for _, e := range p.Edges {
			walk(e.To, from)
		}
	}
	direct := map[string]bool{}
	for x := m; x != nil; x = x.Parent {
		for _, d := range x.Deps {
			if x == m && idle[d.Name] {
				continue
			}
			if d.Package != nil {
				direct[d.Package.Name] = true
			}
			walk(d.Package, x)
			// Packages of the project itself are not in the lock file.
			if own := a.byName[d.Real]; own != nil && own != m {
				for _, p := range own.Deps {
					if needed[p.Name] == "" && (p.Group == inventory.Peer || slices.Contains(p.Also, inventory.Peer)) {
						needed[p.Name] = own.Name
					}
				}
			}
		}
	}
	// A package that is named after another one doesn't work without that. It
	// calls it optional if there are several, like playwright-core.
	for x := m; x != nil; x = x.Parent {
		for _, d := range x.Deps {
			if d.Package == nil || x == m && idle[d.Name] {
				continue
			}
			var of []string
			for _, n := range d.Package.OptionalPeers {
				if wraps(d.Package.Name, n) && find(m, n, nil) != nil && !hasOwn(x, m, n) {
					of = append(of, n)
				}
			}
			if len(of) == 1 && needed[of[0]] == "" {
				needed[of[0]] = d.Package.Name
			}
		}
	}
	for i, list := range []map[string]string{needed, possible} {
		for name, by := range list {
			if a.byName[by] == nil && !direct[by] && strings.HasPrefix(name, "@types/") {
				delete(list, name) // nobody reads the types of what is that far down
			} else if a.byName[by] == nil && !direct[by] && m.Find(name) != nil {
				if list[name] = a.asks(m, idle, name, i == 1); list[name] == "" {
					delete(list, name)
				}
			}
		}
	}
	return needed, possible
}

// wraps reports whether by has its name from another package that it extends:
// playwright-extra from playwright or playwright-core.
func wraps(by, name string) bool {
	return strings.HasPrefix(by, strings.TrimSuffix(name, "-core")+"-") && by != name
}

// hasOwn reports whether the packages that from lists find name without the
// help of m, which lies below: in from itself or above it.
func hasOwn(from, m *inventory.Manifest, name string) bool {
	if from == m {
		return false
	}
	for ; from != nil; from = from.Parent {
		if from.Find(name) != nil {
			return true
		}
	}
	return false
}

// asks finds a package further down that expects name from the project. It
// doesn't if one of the packages above it brings name along, and least of all
// if it is only there because of name.
func (a *analysis) asks(m *inventory.Manifest, idle map[string]bool, name string, optional bool) string {
	seen := map[*inventory.Package]bool{}
	var walk func(p *inventory.Package) string
	walk = func(p *inventory.Package) string {
		if p == nil || seen[p] || p.Name == name {
			return ""
		}
		seen[p] = true
		if !optional && slices.Contains(p.Peers, name) || optional && slices.Contains(p.OptionalPeers, name) {
			return p.Name
		}
		if slices.ContainsFunc(p.Edges, func(e inventory.Edge) bool { return e.To != nil && e.To.Name == name }) {
			return ""
		}
		for _, e := range p.Edges {
			if by := walk(e.To); by != "" {
				return by
			}
		}
		return ""
	}
	for x := m; x != nil && !hasOwn(x, m, name); x = x.Parent {
		for _, d := range x.Deps {
			if d.Name == name || x == m && idle[d.Name] {
				continue
			}
			if by := walk(d.Package); by != "" {
				return by
			}
		}
	}
	return ""
}

var aliasKey = regexp.MustCompile(`^[\^]?([@~$\w][\w@./$~-]*?)(/?\*|/?\(\.\*\)|\$)*$`)

// collectAliases reads the names that a project maps to its own folders, so
// that an import of them is not taken for a missing package.
func (a *analysis) collectAliases(s *scanned) {
	if s.kind != kindConfig {
		return
	}
	add := func(key string) {
		m := aliasKey.FindStringSubmatch(key)
		if m == nil {
			return
		}
		name := strings.TrimSuffix(m[1], "/")
		a.aliases[name] = true
		if n := jsimports.PackageOf(name); n != "" && n != name {
			a.aliases[n] = true
		}
	}
	base := path.Base(s.file.Path)
	if strings.HasPrefix(base, "tsconfig") || strings.HasPrefix(base, "jsconfig") {
		data, err := a.source(s.file)
		if err != nil || data == nil {
			return
		}
		n, err := jsontree.ParseLenient(data)
		if err != nil {
			return
		}
		for _, e := range n.Get("compilerOptions").Get("paths").Entries() {
			add(e.Key)
			if ms, _ := a.owners(s.file.Path); len(ms) > 0 && slices.ContainsFunc(e.Value.Strings(), func(to string) bool { return strings.HasPrefix(to, "../") }) {
				a.link(ms[0], nil)
				if a.outward[ms[0]] == nil {
					a.outward[ms[0]] = map[string][]*inventory.Manifest{}
				}
				first, _, _ := strings.Cut(strings.ToLower(e.Key), "/")
				for _, to := range e.Value.Strings() {
					at, _ := a.owners(path.Join(folder(s.file.Path), to))
					a.outward[ms[0]][first] = append(a.outward[ms[0]][first], at[:min(1, len(at))]...)
				}
			}
		}
		return
	}
	// Bundlers and test runners: any name written as a string or key in
	// their settings can be an alias.
	if slices.ContainsFunc([]string{"webpack", "vite", "vitest", "rollup", "jest", "babel", "craco", "metro", "next", "nuxt", "astro", "svelte", "vue", "rspack", "rsbuild", "esbuild", "tsup", "storybook", "main."}, func(t string) bool { return strings.Contains(strings.ToLower(s.file.Path), t) }) {
		for _, l := range s.code.Strings {
			add(l.Text)
		}
		// Vite and Rollup also take { find: /^react-native$/, replacement }.
		if data, err := a.source(s.file); err == nil {
			for _, m := range findPattern.FindAllSubmatch(data, -1) {
				for _, one := range strings.Split(strings.Trim(plainPattern.Replace(string(m[1])), "()"), "|") {
					add(strings.Trim(one, "()"))
				}
			}
		}
	}
}

var (
	findPattern  = regexp.MustCompile(`\bfind\s*:\s*/((?:\\.|\[[^\]\n]*\]|[^/\\\n\[])+)/`)
	plainPattern = strings.NewReplacer(`\/`, "/", `\.`, ".", `\-`, "-", `(?:`, "(", "^", "", "$", "")
)
