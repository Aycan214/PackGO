package usage

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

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
	{"karma-", "karma"}, {"stylelint-", "stylelint"}, {"commitlint-config-", "commitlint"}, {"remark-", "remark"}, {"rehype-", "remark"}, {"gatsby-", "gatsby"}, {"textlint-rule-", "textlint"}, {"posthtml-", "posthtml"}, {"metalsmith-", "metalsmith"}, {"tslint-", "tslint"}, {"cspell-", "cspell"}, {"typedoc-plugin-", "typedoc"}, {"markdownlint-", "markdownlint"}, {"swagger-", "swagger"},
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

var autoLoad = regexp.MustCompile(`^(karma-|grunt-|gulp-|hexo-|cordova-|@capacitor/|@awesome-cordova-plugins/|@ionic-native/|phonegap-|react-native-|@react-native|expo-|generator-|yeoman-|homebridge-|eleventy-|metalsmith-|hubot-|nodebb-|gitbook-|jsdoc-|@typescript/native|prettier-plugin-|@prettier/plugin-|postcss-|cz-|sequelize-|broccoli-|ember-|@ember|vue-cli-plugin-|@vue/cli-plugin-|@storybook/|storybook-|@parcel/|parcel-|rollup-plugin-|serverless-|electron-|@electron|fastify-|@swc/|@next/|@nx/|@nrwl/|@angular/|@angular-|@fontsource|core-js|regenerator-runtime|tslib|@babel/runtime|@esbuild/|@rollup/|@img/|@tailwindcss/|@iconify|@iconify-json/|sass|less|stylus|encoding|pug|coffeescript|coffee-script|conventional-changelog-|bufferutil|utf-8-validate|canvas|sharp|critters|source-map-support|open-cli|patch-package|postinstall|husky|zone\.js)`)

// pins are packages of data that people list to give the tools which bring
// them along a newer copy. browserslist asks for exactly that.
var pins = map[string]bool{"baseline-browser-mapping": true, "caniuse-lite": true, "electron-to-chromium": true, "node-releases": true}

// byHand are commands that people type themselves, wherever they are listed.
var byHand = map[string]bool{"nodemon": true, "pm2": true, "forever": true, "ts-node": true, "ts-node-dev": true, "tsx": true, "concurrently": true, "prisma": true, "typescript": true, "eslint": true, "prettier": true, "sequelize-cli": true, "knex": true, "serve": true, "http-server": true, "json-server": true, "live-server": true, "vercel": true, "netlify-cli": true, "firebase-tools": true, "wrangler": true, "drizzle-kit": true, "typeorm": true, "npm-check-updates": true, "eas-cli": true, "supabase": true}

// autoLoaded reports whether packages with such a name are usually picked up
// by a framework that finds them by itself.
func autoLoaded(name string) bool {
	return autoLoad.MatchString(name) || strings.Contains(name, "-plugin") || strings.Contains(name, "-preset") || strings.Contains(name, "-loader") || strings.Contains(name, "-adapter") || strings.HasSuffix(name, "-cli") || strings.Contains(name, "/plugin-") || strings.Contains(name, "/preset-")
}

// drivers are packages that another one loads when it is told to by a
// connection string or an option.
var drivers = []struct {
	names []string
	users []string
}{
	{[]string{"pg", "pg-native", "pg-hstore", "pg-query-stream", "mysql", "mysql2", "sqlite3", "@vscode/sqlite3", "better-sqlite3", "tedious", "mariadb", "oracledb", "mssql", "sql.js", "ioredis", "redis", "mongodb", "snowflake-sdk", "@sap/hana-client", "hdb-pool"},
		[]string{"sequelize", "typeorm", "knex", "objection", "bookshelf", "@mikro-orm/core", "drizzle-orm", "drizzle-kit", "@nestjs/typeorm", "@nestjs/sequelize", "@nestjs/microservices", "bull", "bullmq", "connect-session-knex", "@adonisjs/lucid", "@keystone-6/core", "@strapi/strapi", "strapi", "db-migrate", "node-pg-migrate", "kysely"}},
	{[]string{"amqplib", "amqp-connection-manager", "kafkajs", "mqtt", "nats", "@grpc/grpc-js", "@grpc/proto-loader", "class-validator", "class-transformer", "swagger-ui-express", "@fastify/static", "@fastify/view", "hbs", "reflect-metadata", "rxjs", "@nestjs/platform-express", "@nestjs/platform-fastify", "@nestjs/platform-socket.io", "@nestjs/platform-ws", "cache-manager", "webpack"},
		[]string{"@nestjs/core", "@nestjs/common"}},
	{[]string{"pino-pretty"}, []string{"pino", "fastify", "nestjs-pino", "pino-http"}},
	{[]string{"ejs", "pug", "hbs", "handlebars", "express-handlebars", "mustache", "nunjucks", "twig", "jade", "consolidate"}, []string{"express", "koa-views", "@fastify/view", "consolidate", "nodemailer-express-handlebars", "email-templates", "@nestjs-modules/mailer"}},
	{[]string{"sodium", "libsodium-wrappers", "tweetnacl", "@discordjs/opus", "opusscript", "node-opus", "ffmpeg-static", "bufferutil", "utf-8-validate", "erlpack", "zlib-sync"}, []string{"discord.js", "@discordjs/voice", "eris", "ws", "socket.io", "jsdom"}},
	{[]string{"react-dom", "react"}, []string{"next", "gatsby", "@docusaurus/core", "@storybook/react", "react-scripts", "@remix-run/react", "nextra", "@astrojs/react", "@react-email/components"}},
	{[]string{"vue", "vue-template-compiler", "@vue/compiler-sfc", "vue-server-renderer"}, []string{"nuxt", "@vue/cli-service", "vitepress", "vuepress", "vue-loader", "@vitejs/plugin-vue", "@astrojs/vue"}},
	{[]string{"react-native", "@expo/ngrok", "@expo/metro-runtime", "react-native-web", "react-dom"}, []string{"expo"}},
	{[]string{"prettier"}, []string{"eslint-config-prettier", "eslint-plugin-prettier"}},
	{[]string{"sharp"}, []string{"next", "astro", "gatsby-plugin-sharp", "@nuxt/image"}},
	{[]string{"playwright", "@vitest/browser", "@vitest/browser-playwright", "webdriverio", "jsdom", "happy-dom", "@vitest/ui", "@vitest/coverage-v8", "@vitest/coverage-istanbul", "@vitest/coverage-c8"}, []string{"vitest", "@angular/build"}},
	{[]string{"@docusaurus/module-type-aliases", "@docusaurus/tsconfig", "@docusaurus/types", "@docusaurus/preset-classic", "@tsconfig/docusaurus"}, []string{"@docusaurus/core"}},
	{[]string{"workbox-window", "workbox-build"}, []string{"vite-plugin-pwa", "@vite-pwa/nuxt", "workbox-webpack-plugin"}},
	{[]string{"@unocss/reset"}, []string{"unocss", "@unocss/vite"}},
	{[]string{"ts-node", "esbuild-register", "jest-environment-jsdom", "jest-environment-node", "babel-jest", "node-notifier"}, []string{"jest"}},
	{[]string{"tslib", "@angular/compiler", "@angular/platform-browser-dynamic", "@angular/compiler-cli", "@angular/language-service", "zone.js", "typescript"}, []string{"@angular/core"}},
	{[]string{"webpack-cli", "webpack-dev-server"}, []string{"webpack"}},
	{[]string{"grunt-cli"}, []string{"grunt"}},
	// The build stops without them unless the app has a server entry of its own.
	{[]string{"@react-router/node", "isbot", "react", "react-dom"}, []string{"@react-router/dev"}},
	{[]string{"@remix-run/node", "isbot"}, []string{"@remix-run/dev"}},
	{[]string{"@babel/plugin-proposal-private-property-in-object"}, []string{"react-scripts"}},
	{[]string{"vue", "vue-router"}, []string{"nuxt"}},
	{[]string{"svelte", "@sveltejs/vite-plugin-svelte"}, []string{"@sveltejs/kit"}},
	{[]string{"gulp-cli"}, []string{"gulp"}},
}

// configOf maps the name of a settings file to its tool. Having the file is
// a use: editors run these tools without any script.
var configOf = []struct {
	file *regexp.Regexp
	tool []string
}{
	{regexp.MustCompile(`(^|/)(\.eslintrc|eslint\.config\.|\.eslintignore)`), []string{"eslint"}},
	{regexp.MustCompile(`(^|/)(\.prettierrc|prettier\.config\.|\.prettierignore)`), []string{"prettier"}},
	{regexp.MustCompile(`(^|/)(\.stylelintrc|stylelint\.config\.)`), []string{"stylelint"}},
	{regexp.MustCompile(`(^|/)(\.babelrc|babel\.config\.)`), []string{"@babel/core", "babel-core", "@babel/runtime", "@babel/eslint-parser", "babel-loader"}},
	{regexp.MustCompile(`(^|/)jest\.config\.`), []string{"jest"}},
	// Settings in TypeScript need something that reads them.
	{regexp.MustCompile(`(?i)(^|/)(jest\.config|webpack\.[^/]*|gulpfile|karma\.conf|wdio\.[^/]*|knexfile|gruntfile)\.[cm]?ts$`), []string{"ts-node", "tsx", "jiti", "esbuild-register", "@swc-node/register", "@swc/register", "sucrase", "@babel/register"}},
	{regexp.MustCompile(`(^|/)(eslint|postcss)\.config\.[cm]?ts$`), []string{"jiti", "tsx"}},
	{regexp.MustCompile(`(^|/)vitest\.(config|workspace)\.`), []string{"vitest"}},
	{regexp.MustCompile(`(^|/)\.mocharc`), []string{"mocha"}},
	{regexp.MustCompile(`(^|/)\.nycrc`), []string{"nyc"}},
	{regexp.MustCompile(`(^|/)\.c8rc`), []string{"c8"}},
	{regexp.MustCompile(`(^|/)postcss\.config\.|(^|/)\.postcssrc`), []string{"postcss", "postcss-cli", "postcss-loader"}},
	{regexp.MustCompile(`(^|/)tailwind\.config\.`), []string{"tailwindcss"}},
	{regexp.MustCompile(`(^|/)\.husky/`), []string{"husky"}},
	{regexp.MustCompile(`(^|/)(\.lintstagedrc|lint-staged\.config\.)`), []string{"lint-staged"}},
	{regexp.MustCompile(`(^|/)(\.commitlintrc|commitlint\.config\.)`), []string{"@commitlint/cli"}},
	{regexp.MustCompile(`(^|/)\.releaserc|(^|/)release\.config\.`), []string{"semantic-release"}},
	{regexp.MustCompile(`(^|/)\.release-it`), []string{"release-it"}},
	{regexp.MustCompile(`(^|/)nodemon\.json$`), []string{"nodemon"}},
	{regexp.MustCompile(`(^|/)webpack\.[^/]*\.?[jt]s$`), []string{"webpack", "webpack-cli"}},
	{regexp.MustCompile(`(^|/)vite\.config\.`), []string{"vite"}},
	{regexp.MustCompile(`(^|/)rollup\.config\.`), []string{"rollup"}},
	{regexp.MustCompile(`(?i)(^|/)gulpfile\.`), []string{"gulp"}},
	{regexp.MustCompile(`(?i)(^|/)gruntfile\.`), []string{"grunt", "load-grunt-tasks"}},
	{regexp.MustCompile(`(^|/)karma\.conf\.`), []string{"karma"}},
	{regexp.MustCompile(`(^|/)playwright\.config\.`), []string{"@playwright/test", "playwright"}},
	{regexp.MustCompile(`(^|/)cypress\.config\.|(^|/)cypress\.json$`), []string{"cypress"}},
	{regexp.MustCompile(`(^|/)\.storybook/`), []string{"storybook"}},
	{regexp.MustCompile(`(^|/)biome\.jsonc?$`), []string{"@biomejs/biome"}},
	{regexp.MustCompile(`(^|/)turbo\.json$`), []string{"turbo"}},
	{regexp.MustCompile(`(^|/)nx\.json$`), []string{"nx"}},
	{regexp.MustCompile(`(^|/)lerna\.json$`), []string{"lerna"}},
	{regexp.MustCompile(`(^|/)knip\.(json|ts|js)`), []string{"knip"}},
	{regexp.MustCompile(`(^|/)\.changeset/`), []string{"@changesets/cli"}},
	{regexp.MustCompile(`(^|/)patches/[^/]+\.patch$`), []string{"patch-package"}},
	{regexp.MustCompile(`\.prisma$`), []string{"prisma", "@prisma/client"}},
	{regexp.MustCompile(`(^|/)\.markdownlint`), []string{"markdownlint-cli", "markdownlint-cli2", "markdownlint"}},
	{regexp.MustCompile(`(^|/)angular\.json$`), []string{"@angular/cli", "@angular/core", "@angular-devkit/build-angular", "@angular/build"}},
	{regexp.MustCompile(`(^|/)tslint\.json$`), []string{"tslint"}},
	{regexp.MustCompile(`(^|/)typedoc\.json$`), []string{"typedoc"}},
	{regexp.MustCompile(`(^|/)\.size-limit`), []string{"size-limit"}},
	{regexp.MustCompile(`(^|/)commitlint`), []string{"@commitlint/cli"}},
	{regexp.MustCompile(`(^|/)firebase\.json$`), []string{"firebase-tools"}},
	{regexp.MustCompile(`(^|/)wrangler\.(toml|jsonc?)$`), []string{"wrangler"}},
	{regexp.MustCompile(`\.(ts|tsx|mts|cts)$|(^|/)tsconfig[^/]*\.json$`), []string{"typescript"}},
	{regexp.MustCompile(`\.(scss|sass)$`), []string{"sass", "node-sass", "sass-embedded", "sass-loader"}},
	{regexp.MustCompile(`\.less$`), []string{"less", "less-loader"}},
	{regexp.MustCompile(`\.styl$`), []string{"stylus", "stylus-loader"}},
	{regexp.MustCompile(`\.pug$`), []string{"pug", "pug-plain-loader", "jade"}},
	{regexp.MustCompile(`\.ejs$`), []string{"ejs"}},
	{regexp.MustCompile(`\.hbs$|\.handlebars$`), []string{"hbs", "handlebars", "express-handlebars"}},
	{regexp.MustCompile(`\.graphql$|\.gql$`), []string{"graphql", "graphql-tag", "@graphql-codegen/cli"}},
	{regexp.MustCompile(`\.mdx$`), []string{"@mdx-js/react", "@mdx-js/loader", "@next/mdx", "@astrojs/mdx"}},
	{regexp.MustCompile(`\.vue$`), []string{"vue", "@vue/compiler-sfc", "vue-template-compiler", "vue-loader", "@vitejs/plugin-vue"}},
	{regexp.MustCompile(`\.svelte$`), []string{"svelte", "svelte-check", "svelte-preprocess"}},
	{regexp.MustCompile(`\.coffee$`), []string{"coffeescript", "coffee-script"}},
	{regexp.MustCompile(`(^|/)metro\.config\.`), []string{"metro", "@react-native/metro-config"}},
	{regexp.MustCompile(`(^|/)app\.json$`), []string{"expo"}},
}

type toolFile struct {
	path  string
	tools []string
	jsx   bool
}

// toolFiles lists the files whose name alone shows that a tool is in use.
func (a *analysis) toolFiles() []toolFile {
	var out []toolFile
	for _, f := range a.t.Files {
		x := toolFile{path: f.Path}
		for _, c := range configOf {
			if c.file.MatchString(f.Path) {
				x.tools = append(x.tools, c.tool...)
			}
		}
		if e := path.Ext(f.Path); e == ".jsx" || e == ".tsx" {
			x.jsx = true
		}
		if x.jsx || len(x.tools) > 0 {
			out = append(out, x)
		}
	}
	return out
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
			if u := r.Uses[tool]; u != nil && len(u.Other) == 0 {
				u.other(Place{File: f.path}, "file")
			}
		}
		if f.jsx && !jsx {
			jsx = true
			settle("react", Place{File: f.path}, "jsx")
		}
	}
	for _, group := range drivers {
		for _, user := range group.users {
			if m.Find(user) == nil {
				continue
			}
			for _, name := range group.names {
				if r.Uses[name] != nil {
					settle(name, Place{File: m.Path, Line: m.Find(user).Line}, "driver:"+user)
				}
			}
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
		if p := by(needed); p != "" {
			u.Leans, u.on = LeansPeer, p
		} else if t := typesOf(name); t != "" && a.typesNeeded(r, t, idle) {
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

func (a *analysis) typesNeeded(r *Result, real string, idle map[string]bool) bool {
	for m := r.Manifest; m != nil; m = m.Parent {
		if m.Find(real) != nil && (m != r.Manifest || !idle[real]) {
			return true
		}
	}
	return false
}

// peers collects what the installed packages expect to find: needed is what
// they require, possible what they can use if it is there.
func (a *analysis) peers(m *inventory.Manifest, idle map[string]bool) (needed, possible map[string]string) {
	needed, possible = map[string]string{}, map[string]string{}
	seen := map[*inventory.Package]bool{}
	var walk func(p *inventory.Package)
	walk = func(p *inventory.Package) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		for _, n := range p.Peers {
			if needed[n] == "" && n != p.Name {
				needed[n] = p.Name
			}
		}
		for _, n := range p.OptionalPeers {
			if possible[n] == "" && n != p.Name {
				possible[n] = p.Name
			}
		}
		for _, e := range p.Edges {
			walk(e.To)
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
			walk(d.Package)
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
	for i, list := range []map[string]string{needed, possible} {
		for name, by := range list {
			if a.byName[by] == nil && !direct[by] && m.Find(name) != nil {
				if list[name] = a.asks(m, idle, name, i == 1); list[name] == "" {
					delete(list, name)
				}
			}
		}
	}
	return needed, possible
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
	for x := m; x != nil; x = x.Parent {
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
		data, err := a.t.Source(s.file)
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
	}
}
