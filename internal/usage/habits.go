package usage

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/project"
	"github.com/Aycan214/packgo/internal/semver"
)

// Some packages work without an import and without standing in a settings
// file, because a tool looks for them by itself. Habits are what is known
// about that: which tool does it, and which word in the project tells it to.
// A package of such a kind is only left alone if tool and word are there.
type habit struct {
	names *regexp.Regexp
	// with are packages that load it. One of them has to be listed, and must
	// not bring a copy of its own along.
	with []string
	// signs are words that turn it on, any of which has to be there; "%" is
	// what the first group of names matched.
	signs []string
	where *regexp.Regexp // files in which a sign counts; nil for all
	// sure: tool and word are proof of a use. Without, they are a hint.
	sure bool
	// own: the tool needs the project to list it, even if it brings a copy.
	own bool
	// unless matches files of a package that make it needless.
	unless *regexp.Regexp
}

// scriptsOf marks the scripts of a package.json, which have no path of their
// own.
const scriptsOf = "#scripts"

func names(list ...string) *regexp.Regexp {
	for i, n := range list {
		list[i] = regexp.QuoteMeta(n)
	}
	return regexp.MustCompile("^(" + strings.Join(list, "|") + ")$")
}

var (
	commandLines = regexp.MustCompile(`#scripts$|\.(sh|bash|ps1|cmd|bat|mk|ya?ml)$|(^|/)(Makefile|Justfile|Dockerfile|Procfile)`)
	viteSettings = regexp.MustCompile(`#scripts$|(^|/)(vite|vitest)[^/]*$|(^|/)\.github/`)
	angularFile  = regexp.MustCompile(`(^|/)(angular|project)\.json$`)
	expoFile     = regexp.MustCompile(`(^|/)(app|eas)(\.config)?\.(json|js|ts)$`)
	serverEntry  = regexp.MustCompile(`(^|/)entry\.server\.[jt]sx?$`)
	databases    = []string{"sequelize", "sequelize-typescript", "sequelize-cli", "typeorm", "knex", "objection", "bookshelf", "@mikro-orm/core", "drizzle-orm", "drizzle-kit", "@nestjs/typeorm", "@nestjs/sequelize", "connect-session-knex", "@adonisjs/lucid", "@keystone-6/core", "@strapi/strapi", "strapi", "db-migrate", "node-pg-migrate", "kysely-codegen", "db0", "umzug"}
)

var habits = []habit{
	// Database drivers: a dialect or an address in the settings.
	{names: names("pg", "pg-native", "pg-hstore", "pg-query-stream"), with: databases, signs: []string{"postgres", `"pg"`, `'pg'`}, sure: true},
	{names: names("mysql", "mysql2", "mariadb"), with: databases, signs: []string{"mysql", "maria"}, sure: true},
	{names: names("sqlite3", "@vscode/sqlite3", "better-sqlite3", "sql.js"), with: databases, signs: []string{"sqlite", "sql.js", "sqljs"}, sure: true},
	{names: names("tedious", "mssql"), with: databases, signs: []string{"mssql", "sqlserver", "SqlServer"}, sure: true},
	{names: names("oracledb"), with: databases, signs: []string{"oracle"}, sure: true},
	{names: names("snowflake-sdk"), with: databases, signs: []string{"snowflake"}, sure: true},
	{names: names("@sap/hana-client", "hdb-pool"), with: databases, signs: []string{"hana", "sap"}, sure: true},
	{names: names("mongodb"), with: []string{"typeorm", "@mikro-orm/core", "@nestjs/typeorm"}, signs: []string{"mongodb"}, sure: true},
	{names: names("redis", "ioredis"), with: []string{"typeorm", "@nestjs/microservices", "@nestjs/typeorm"}, signs: []string{"redis", "REDIS"}, sure: true},
	// NestJS
	{names: names("@nestjs/platform-express", "reflect-metadata", "rxjs"), with: []string{"@nestjs/core", "@nestjs/common"}, sure: true},
	{names: names("@nestjs/platform-socket.io", "@nestjs/platform-ws"), with: []string{"@nestjs/core", "@nestjs/websockets"}, signs: []string{"WebSocketGateway"}, sure: true},
	{names: names("class-validator", "class-transformer"), with: []string{"@nestjs/core", "@nestjs/common"}, signs: []string{"ValidationPipe", "ClassSerializerInterceptor"}, sure: true},
	{names: names("swagger-ui-express"), with: []string{"@nestjs/swagger"}, sure: true},
	{names: names("@fastify/static", "@fastify/view"), with: []string{"@nestjs/platform-fastify"}, sure: true},
	{names: names("cache-manager"), with: []string{"@nestjs/common"}, signs: []string{"CacheModule"}, sure: true},
	{names: names("amqplib", "amqp-connection-manager", "kafkajs", "mqtt", "nats", "@grpc/grpc-js", "@grpc/proto-loader"), with: []string{"@nestjs/microservices"}, signs: []string{"Transport."}, sure: true},
	// Servers and bots
	{names: names("pino-pretty"), with: []string{"pino", "fastify", "nestjs-pino", "pino-http"}, signs: []string{"pino-pretty"}, sure: true},
	{names: regexp.MustCompile(`^(ejs|pug|hbs|jade|twig|nunjucks|mustache|handlebars)$`), with: []string{"express", "koa-views", "@fastify/view", "consolidate"}, signs: []string{`"%"`, `'%'`, ".%"}, sure: true},
	{names: names("ejs", "pug", "hbs", "handlebars", "nunjucks", "mustache"), with: []string{"nodemailer-express-handlebars", "email-templates", "@nestjs-modules/mailer"}, sure: true},
	{names: names("sodium", "sodium-native", "libsodium-wrappers", "tweetnacl", "@discordjs/opus", "opusscript", "node-opus", "ffmpeg-static", "@snazzah/davey"), with: []string{"@discordjs/voice", "eris", "discord-player"}, sure: true},
	{names: names("bufferutil", "utf-8-validate", "erlpack", "zlib-sync"), with: []string{"discord.js", "@discordjs/ws", "eris", "ws", "socket.io", "socket.io-client", "engine.io", "jsdom"}, sure: true},
	{names: names("@react-email/render"), with: []string{"resend"}, signs: []string{"react:"}},
	// Frameworks
	{names: names("react-dom", "react"), with: []string{"next", "gatsby", "@docusaurus/core", "@storybook/react", "react-scripts", "@remix-run/react", "nextra", "@astrojs/react", "@react-email/components", "@react-router/dev"}, sure: true},
	{names: names("vue", "vue-template-compiler", "@vue/compiler-sfc", "vue-server-renderer"), with: []string{"nuxt", "@vue/cli-service", "vitepress", "vuepress", "vue-loader", "@vitejs/plugin-vue", "@astrojs/vue"}, sure: true},
	{names: names("react-native", "@expo/ngrok", "@expo/metro-runtime", "react-native-web", "react-dom"), with: []string{"expo"}, sure: true},
	{names: names("@emotion/react", "@emotion/styled"), with: []string{"@mui/material", "@mui/system", "@mui/joy", "@mui/lab"}, sure: true},
	{names: names("sharp"), with: []string{"next", "astro", "gatsby-plugin-sharp", "@nuxt/image", "ipx"}, sure: true},
	{names: names("@docusaurus/module-type-aliases", "@docusaurus/tsconfig", "@docusaurus/types", "@docusaurus/preset-classic", "@tsconfig/docusaurus"), with: []string{"@docusaurus/core"}, sure: true, own: true},
	{names: names("@mdx-js/react"), with: []string{"@docusaurus/core"}, sure: true, own: true}, // what it makes of a page imports it
	{names: names("workbox-window", "workbox-build"), with: []string{"vite-plugin-pwa", "@vite-pwa/nuxt", "workbox-webpack-plugin"}, sure: true},
	{names: names("@angular/compiler", "@angular/compiler-cli", "@angular/language-service", "zone.js", "typescript"), with: []string{"@angular/core"}, sure: true},
	{names: names("@angular/platform-browser-dynamic"), with: []string{"karma", "jest-preset-angular", "@analogjs/vitest-angular"}, sure: true},
	{names: names("@angular/ssr", "@angular/platform-server"), with: []string{"@angular/core"}, signs: []string{`"ssr"`, `"server"`, `"prerender"`}, where: angularFile},
	// The build stops without them unless the app has a server entry of its own.
	{names: names("@react-router/node", "isbot"), with: []string{"@react-router/dev"}, sure: true, own: true, unless: serverEntry},
	{names: names("@remix-run/node", "isbot"), with: []string{"@remix-run/dev"}, sure: true, own: true, unless: serverEntry},
	{names: names("svelte", "@sveltejs/vite-plugin-svelte"), with: []string{"@sveltejs/kit"}, sure: true},
	{names: regexp.MustCompile(`^(@vue/cli-plugin-|vue-cli-plugin-)`), with: []string{"@vue/cli-service"}},
	{names: regexp.MustCompile(`^(ember-|@ember|broccoli-)`), with: []string{"ember-cli", "ember-source"}},
	{names: regexp.MustCompile(`^hexo-`), with: []string{"hexo"}},
	{names: regexp.MustCompile(`^(@strapi/plugin-|strapi-plugin-)`), with: []string{"@strapi/strapi", "strapi"}},
	{names: names("@shopify/theme", "@shopify/app"), with: []string{"@shopify/cli"}},
	{names: regexp.MustCompile(`^(@nativescript/|nativescript-)`), with: []string{"@nativescript/core", "nativescript", "tns-core-modules"}},
	{names: regexp.MustCompile(`^(homebridge-|hubot-|nodebb-|gitbook-|yeoman-|generator-|meteor-)`)},
	// The code that a generator makes imports its runtime.
	{names: names("@protobuf-ts/runtime", "@protobuf-ts/runtime-rpc"), with: []string{"@protobuf-ts/plugin", "@protobuf-ts/protoc"}, own: true},
	{names: names("@bufbuild/protobuf", "@connectrpc/connect", "protobufjs", "long", "google-protobuf", "grpc-web", "@grpc/grpc-js"), with: []string{"@bufbuild/protoc-gen-es", "@connectrpc/protoc-gen-connect-es", "ts-proto", "ts-protoc-gen", "protoc-gen-ts", "grpc-tools", "grpc_tools_node_protoc_ts", "protoc-gen-grpc-web", "protobufjs-cli"}, own: true},
	{names: names("graphql", "graphql-tag", "graphql-request", "@graphql-typed-document-node/core"), with: []string{"@graphql-codegen/cli", "relay-compiler", "gql.tada"}},
	{names: names("axios", "form-data", "@hey-api/client-fetch", "@hey-api/client-axios"), with: []string{"@openapitools/openapi-generator-cli", "openapi-typescript-codegen", "@hey-api/openapi-ts", "orval", "swagger-typescript-api"}, own: true},
	{names: names("@prisma/client"), with: []string{"prisma"}, sure: true},
	{names: names("@mdx-js/loader", "@mdx-js/react"), with: []string{"@next/mdx"}, sure: true},
	// Apps for phones: native code that works as soon as it is linked.
	{names: names("expo-system-ui"), with: []string{"expo"}, signs: []string{"userInterfaceStyle"}, where: expoFile, sure: true},
	{names: names("expo-dev-client", "expo-dev-menu", "expo-dev-launcher", "expo-updates", "expo-splash-screen", "expo-insights", "expo-asset", "expo-font", "expo-constants", "expo-linking", "expo-modules-core", "expo-notifications", "expo-navigation-bar", "expo-localization", "expo-build-properties"), with: []string{"expo"}},
	{names: names("react-native-screens", "react-native-gesture-handler", "react-native-safe-area-context", "react-native-reanimated", "react-native-worklets", "react-native-worklets-core", "react-native-nitro-modules", "react-native-edge-to-edge", "react-native-bootsplash", "react-native-splash-screen", "react-native-code-push", "react-native-performance", "react-native-flipper", "@sentry/react-native", "@babel/runtime"), with: []string{"expo", "react-native"}},
	{names: regexp.MustCompile(`^(@react-native-community/cli|@react-native/|@react-native-firebase/)`), with: []string{"expo", "react-native"}},
	{names: regexp.MustCompile(`^@capacitor/(core|cli|android|ios|splash-screen|status-bar|keyboard|push-notifications)$`), with: []string{"@capacitor/core", "@capacitor/cli", "@capacitor/android", "@capacitor/ios"}, own: true},
	{names: regexp.MustCompile(`^(cordova-|phonegap-)`), with: []string{"cordova", "cordova-android", "cordova-ios", "@ionic/angular", "@ionic/cli"}, own: true},
	// Tests
	{names: names("jsdom"), with: []string{"vitest", "@angular/build"}, signs: []string{"jsdom"}, sure: true},
	{names: names("happy-dom"), with: []string{"vitest", "@angular/build"}, signs: []string{"happy-dom"}, sure: true},
	{names: names("vitest"), with: []string{"@angular/build", "@nx/angular"}, signs: []string{":unit-test"}, where: angularFile, sure: true},
	{names: names("jsdom", "happy-dom"), with: []string{"vitest"}, signs: []string{":unit-test"}, where: angularFile, sure: true},
	{names: names("playwright", "webdriverio", "@vitest/browser", "@vitest/browser-playwright"), with: []string{"vitest", "@angular/build"}, signs: []string{"browser"}, where: viteSettings, sure: true},
	{names: names("@vitest/ui"), with: []string{"vitest"}, signs: []string{"--ui", "ui:"}, where: viteSettings, sure: true},
	{names: names("@vitest/coverage-v8", "@vitest/coverage-istanbul", "@vitest/coverage-c8"), with: []string{"vitest", "@angular/build"}, signs: []string{"coverage"}, where: viteSettings, sure: true},
	{names: regexp.MustCompile(`^jest-environment-(jsdom)$`), with: []string{"jest", "@jest/core", "jest-cli"}, signs: []string{"%"}, sure: true},
	{names: names("node-notifier"), with: []string{"jest"}, signs: []string{"notify"}, sure: true},
	{names: regexp.MustCompile(`^@playwright/browser-`), with: []string{"playwright", "@playwright/test", "playwright-core"}, sure: true},
	{names: names("@vscode/test-electron"), with: []string{"@vscode/test-cli"}, sure: true, own: true},
	{names: names("@vitest/coverage-v8", "@vitest/coverage-istanbul", "@vitest/browser", "@vitest/browser-playwright", "playwright"), with: []string{"@storybook/addon-vitest", "@storybook/experimental-addon-test"}},
	{names: regexp.MustCompile(`^(@wdio/|wdio-)`), with: []string{"@wdio/cli", "webdriverio"}},
	// Tools that take what package.json lists
	{names: regexp.MustCompile(`^(@size-limit/|size-limit-)`), with: []string{"size-limit"}, sure: true, own: true},
	{names: regexp.MustCompile(`^@lerna-lite/`), with: []string{"@lerna-lite/cli"}, own: true},
	{names: regexp.MustCompile(`^@(nx|nrwl)/`), with: []string{"nx"}, own: true},
	{names: names("@swc-node/register", "@swc/core", "ts-node", "tsconfig-paths"), with: []string{"nx"}, own: true},
	{names: names("@typescript-eslint/eslint-plugin", "@typescript-eslint/parser"), with: []string{"@nx/eslint-plugin", "@nrwl/eslint-plugin-nx"}, sure: true, own: true, unless: flatConfig},
	{names: names("eslint-config-prettier"), with: []string{"@nx/eslint-plugin", "@nrwl/eslint-plugin-nx"}, sure: true, own: true},
	{names: names("oxlint-tsgolint"), with: []string{"oxlint", "vite-plus"}, signs: []string{"--type-aware", "--type-check", "typeAware", "typeCheck"}, sure: true},
	// Build tools
	{names: names("terser"), with: []string{"vite"}, signs: []string{`"terser"`, `'terser'`}, where: viteSettings, sure: true},
	{names: names("lightningcss"), with: []string{"vite"}, signs: []string{`"lightningcss"`, `'lightningcss'`}, where: viteSettings, sure: true},
	{names: names("webpack-cli"), with: []string{"webpack"}, signs: []string{"webpack"}, where: commandLines, sure: true},
	{names: names("webpack-dev-server"), with: []string{"webpack"}, signs: []string{"serve", "webpack-dev-server"}, where: commandLines, sure: true},
	{names: names("grunt-cli"), with: []string{"grunt"}, signs: []string{"grunt"}, where: commandLines, sure: true},
	{names: names("gulp-cli"), with: []string{"gulp"}, signs: []string{"gulp"}, where: commandLines, sure: true},
	{names: regexp.MustCompile(`^grunt-`), with: []string{"load-grunt-tasks", "jit-grunt", "matchdep"}},
	{names: regexp.MustCompile(`^gulp-`), with: []string{"gulp-load-plugins"}},
	{names: names("tslib"), signs: []string{"importHelpers"}, sure: true},
	{names: names("tslib"), with: []string{"@rollup/plugin-typescript"}, sure: true},
	{names: names("@babel/plugin-proposal-private-property-in-object"), with: []string{"react-scripts"}, sure: true},
	{names: names("core-js", "core-js-pure", "regenerator-runtime"), with: []string{"@vue/cli-plugin-babel", "@babel/runtime-corejs3"}, sure: true},
	{names: names("core-js", "core-js-pure", "regenerator-runtime", "@babel/runtime-corejs3", "@babel/runtime-corejs2"), signs: []string{"useBuiltIns", "corejs"}},
	{names: names("@babel/runtime"), signs: []string{"transform-runtime"}},
	{names: names("@babel/runtime"), with: []string{"gatsby", "@vue/cli-plugin-babel", "babel-preset-react-app"}},
	{names: names("babel-plugin-react-compiler"), signs: []string{"reactCompiler"}, sure: true},
	{names: names("critters", "beasties"), signs: []string{"optimizeCss", "inlineCritical"}},
	{names: names("@swc/core"), signs: []string{`"swc"`, `'swc'`, ".swcrc"}},
	{names: names("@swc/core"), with: []string{"tsup", "unplugin-swc"}, signs: []string{"emitDecoratorMetadata"}},
	{names: names("@swc/helpers"), signs: []string{"externalHelpers"}, sure: true},
	{names: names("@swc/helpers"), with: []string{"next"}},
	{names: names("pug", "pug-plain-loader"), signs: []string{`lang="pug"`, `lang='pug'`}, sure: true},
	{names: names("sass-loader", "less-loader", "stylus-loader"), with: []string{"@vue/cli-service", "laravel-mix", "@quasar/app-webpack", "@nuxt/webpack-builder", "@rspack/cli"}, sure: true},
	{names: regexp.MustCompile(`^parcel-plugin-`), with: []string{"parcel-bundler"}},
	{names: names("buffer", "process", "util", "events", "assert", "stream-browserify", "crypto-browserify", "path-browserify", "browserify-zlib", "stream-http", "https-browserify", "os-browserify", "querystring-es3", "url", "vm-browserify", "timers-browserify", "tty-browserify", "constants-browserify", "domain-browser", "punycode", "string_decoder", "console-browserify", "react-refresh"), with: []string{"parcel", "parcel-bundler", "@parcel/core"}, own: true},
	{names: regexp.MustCompile(`^@storybook/(builder|manager)-`), with: []string{"storybook", "@storybook/react", "@storybook/vue", "@storybook/vue3", "@storybook/angular", "@storybook/html"}},
	{names: names("electron-builder-squirrel-windows", "dmg-builder", "dmg-license"), with: []string{"electron-builder"}, own: true},
	{names: regexp.MustCompile(`^conventional-changelog-(\w[\w-]*)$`), signs: []string{`"%"`, `'%'`, ": %", "-p %", "--preset %", "--preset=%"}},
	{names: regexp.MustCompile(`^@iconify-json/(.+)$`), signs: []string{"~icons/%/", "virtual:icons/%/"}, sure: true},
	{names: regexp.MustCompile(`^@iconify-json/(.+)$`), signs: []string{"%:", "i-%-", "%--"}},
	{names: names("@iconify/json"), with: []string{"unplugin-icons", "@iconify/tailwind", "@iconify/tailwind4", "unocss", "@unocss/preset-icons", "astro-icon", "@egoist/tailwindcss-icons"}},
	{names: names("canvas"), with: []string{"jsdom", "jest-environment-jsdom", "konva", "fabric", "pdfjs-dist", "chartjs-node-canvas", "jest-canvas-mock", "vega", "vega-lite"}},
	{names: names("fibers"), with: []string{"sass", "sass-loader"}},
}

// helpers are packages that code imports once a compiler went over it.
var helpers = map[string]bool{"tslib": true, "@babel/runtime": true, "@babel/runtime-corejs2": true, "@babel/runtime-corejs3": true, "@swc/helpers": true, "@oxc-project/runtime": true, "core-js": true, "core-js-pure": true, "regenerator-runtime": true}

// platform are packages that hold a program for one kind of computer. Tools
// pick theirs, and people list some to help an installer that misses them.
var platform = regexp.MustCompile(`[-/](linux|darwin|win32|freebsd|android|wasm|wasm32)([-./]|$)`)

// native are tools that link what the app itself lists, whoever imports it.
var native = []string{"expo", "react-native", "electron", "electron-vite", "electron-builder", "@electron-forge/cli", "serverless", "webpack-node-externals", "@capacitor/core"}

// wanted returns every sign that a declared package makes worth looking for.
func (a *analysis) wanted() []string {
	seen := map[string]bool{"external": true, "External": true, "oist": true}
	listed := map[string]bool{}
	for _, m := range a.byDir {
		for _, d := range m.Deps {
			listed[d.Name] = true
			for _, h := range habits {
				for _, s := range h.words(d.Real) {
					seen[s] = true
				}
			}
		}
	}
	for _, l := range a.p.Locks {
		for _, p := range l.Packages {
			for _, n := range p.OptionalPeers {
				if listed[n] {
					for _, w := range partsOf(n, p.Name) {
						seen[w] = true
					}
				}
			}
		}
	}
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	return out
}

// partsOf are the words in the name of an optional peer that say which part
// of by it is for.
func partsOf(name, by string) []string {
	var out []string
	for _, w := range splitName.Split(strings.ToLower(name), -1) {
		if len(w) > 3 && !strings.Contains(strings.ToLower(by), w) && !vague[w] {
			out = append(out, w, strings.ToUpper(w[:1])+w[1:])
		}
	}
	return out
}

var vague = map[string]bool{"react": true, "core": true, "client": true, "plugin": true, "types": true, "node": true, "loader": true, "config": true, "server": true, "utils": true, "tools": true, "library": true, "helpers": true}

// words are the signs of a habit for one package, nil if it isn't about it.
func (h habit) words(name string) []string {
	m := h.names.FindStringSubmatch(name)
	if m == nil {
		return nil
	}
	var out []string
	for _, s := range h.signs {
		if strings.Contains(s, "%") {
			s = strings.ReplaceAll(s, "%", m[1])
		}
		out = append(out, s)
	}
	return out
}

// says returns a file that concerns m and has one of the words.
func (a *analysis) says(m *inventory.Manifest, words []string, where *regexp.Regexp) string {
	for _, w := range words {
		for _, f := range a.signs[w] {
			if where != nil && !where.MatchString(f) {
				continue
			}
			if a.concerns(f, m) {
				return f
			}
		}
	}
	return ""
}

// holds reports whether m has a file whose path matches.
func (a *analysis) holds(m *inventory.Manifest, what *regexp.Regexp) bool {
	return slices.ContainsFunc(a.t.Files, func(f project.File) bool {
		return (m.Dir == "" || strings.HasPrefix(f.Path, m.Dir+"/")) && what.MatchString(f.Path)
	})
}

// above reports whether x is m or lies over it.
func above(x, m *inventory.Manifest) bool {
	for ; m != nil; m = m.Parent {
		if m == x {
			return true
		}
	}
	return false
}

// brings reports whether a package of the project installs another one for
// itself, so that nobody has to list that.
func brings(d *inventory.Dependency, name string) bool {
	return d.Package != nil && !slices.Contains(d.Package.Peers, name) && !slices.Contains(d.Package.OptionalPeers, name) &&
		slices.ContainsFunc(d.Package.Edges, func(e inventory.Edge) bool { return e.Name == name })
}

// find looks for a package in a manifest and those above it. Packages in
// idle don't count in m itself.
func find(m *inventory.Manifest, name string, idle map[string]bool) *inventory.Dependency {
	for x := m; x != nil; x = x.Parent {
		if d := x.Find(name); d != nil && !(x == m && idle[d.Name]) {
			return d
		}
	}
	return nil
}

// hint is what habits say about a package.
type hint struct {
	sure   bool // it is in use, because of at and the package on
	at     Place
	on     string
	Reason string // why it may be in use
	args   []any
}

// loaded works out whether a tool loads a package without being told by name.
func (a *analysis) loaded(m *inventory.Manifest, u *Use, idle map[string]bool) hint {
	name := u.Dep.Real
	var maybe hint
	for _, h := range habits {
		if !h.names.MatchString(name) {
			continue
		}
		var by *inventory.Dependency
		for _, w := range h.with {
			if d := find(m, w, idle); d != nil && d != u.Dep && (h.own || !brings(d, name)) {
				by = d
				break
			}
		}
		if by == nil && len(h.with) > 0 || h.unless != nil && a.holds(m, h.unless) {
			continue
		}
		x := hint{sure: h.sure, at: Place{File: m.Path}}
		if by != nil {
			x.on, x.at.Line = by.Name, by.Line
			x.Reason = "%s can load it without being told to"
			x.args = []any{by.Name}
		} else {
			x.Reason = "packages of this kind are often loaded without being named in the code"
		}
		if len(h.signs) > 0 {
			f := a.says(m, h.words(name), h.where)
			if f == "" {
				if by != nil && h.sure && maybe.Reason == "" {
					if from := a.unseen(m, by.Name, idle); from != "" {
						maybe = hint{Reason: "settings of %s come from %s, and that may turn it on", args: []any{by.Name, from}}
					}
				}
				continue
			}
			x.at = Place{File: strings.TrimSuffix(f, scriptsOf)}
			if by == nil {
				x.Reason = "%s has a setting that can load it"
				x.args = []any{x.at.File}
			}
		}
		if h.sure {
			return hint{sure: true, at: x.at, on: x.on}
		}
		if maybe.Reason == "" {
			maybe = x
		}
	}
	if maybe.Reason != "" {
		return maybe
	}
	if x := a.partFor(m, name, idle); x.on != "" {
		return x
	}
	self := func(tool string) hint {
		return hint{Reason: "%s can load it without being told to", args: []any{tool}}
	}
	switch {
	case platform.MatchString(name):
		return hint{Reason: "it holds a program for one kind of computer, and tools pick theirs by themselves"}
	case strings.HasPrefix(name, "karma-"):
		// Karma loads every such package, unless its settings list some.
		if find(m, "karma", idle) != nil {
			return self("karma")
		}
	case strings.Contains(name, "prettier") && strings.Contains(name, "plugin"):
		if d := find(m, "prettier", idle); d != nil && !atLeastMajor(d, 3) {
			return self("prettier")
		}
	case parcelKind(name) != "":
		if find(m, "parcel", idle) != nil && a.kinds["."+parcelKind(name)] {
			return self("parcel")
		}
	case strings.Contains(name, "eslint-plugin") || strings.Contains(name, "stylelint"):
		// Shared settings of the old kind load plugins from the project.
		if by := a.broughtBy(m, name, idle); by != "" && !a.flat[m] {
			return hint{Reason: "%s loads it too, and may expect it in the project", args: []any{by}}
		}
	}
	return hint{}
}

// parcelKind is the kind of file that a transformer of Parcel is for.
func parcelKind(name string) string {
	kind, _ := strings.CutPrefix(name, "@parcel/transformer-")
	if kind == name {
		return ""
	}
	if k := map[string]string{"stylus": "styl", "coffeescript": "coffee", "svg-react": "svg", "typescript-types": "ts", "typescript-tsc": "ts"}[kind]; k != "" {
		return k
	}
	return kind
}

func atLeastMajor(d *inventory.Dependency, major uint64) bool {
	v := d.Range
	if d.Package != nil {
		v = d.Package.Version
	}
	x, ok := semver.Parse(strings.TrimLeft(v, "^~>=v "))
	return !ok || x.Major >= major
}

// broughtBy returns a package of shared settings that the project lists and
// that has name among its own dependencies.
func (a *analysis) broughtBy(m *inventory.Manifest, name string, idle map[string]bool) string {
	for x := m; x != nil; x = x.Parent {
		for _, d := range x.Deps {
			if d.Name != name && !(x == m && idle[d.Name]) && (strings.Contains(d.Name, "eslint-config") || strings.Contains(d.Name, "stylelint-config") || strings.Contains(d.Name, "style-guide")) && d.Package != nil &&
				slices.ContainsFunc(d.Package.Edges, func(e inventory.Edge) bool { return e.Name == name }) {
				return d.Name
			}
		}
	}
	return ""
}

// present are packages that others use as soon as they find them. Of any
// other optional peer something in the project has to ask for the part that
// needs it.
var present = map[string]bool{"encoding": true, "bufferutil": true, "utf-8-validate": true, "canvas": true, "supports-color": true, "fsevents": true, "pg-native": true, "typescript": true, "eslint": true, "prettier": true, "postcss": true, "vite": true, "webpack": true, "rollup": true, "esbuild": true, "graphql": true, "jest": true, "vitest": true, "vue-tsc": true, "sass": true, "sass-embedded": true, "node-sass": true, "less": true, "stylus": true, "sugarss": true, "@opentelemetry/api": true, "react": true, "react-dom": true, "react-native": true, "vue": true, "svelte": true, "react-is": true, "use-sync-external-store": true, "kerberos": true, "snappy": true, "socks": true, "gcp-metadata": true, "mongodb-client-encryption": true, "@mongodb-js/zstd": true, "@aws-sdk/credential-providers": true, "aws-crt": true, "@aws-sdk/signature-v4-crt": true, "@aws-sdk/signature-v4a": true, "ws": true, "ajv": true, "karma": true, "nx": true, "tailwindcss": true, "react-native-b4a": true, "bare-url": true, "@emotion/react": true, "@emotion/styled": true, "@emotion/css": true, "@emotion/cache": true, "@testing-library/dom": true}

// asked reports whether something may turn on what by does with an optional
// peer.
func (a *analysis) asked(m *inventory.Manifest, by, name string) bool {
	if present[name] || strings.HasPrefix(name, "@types/") {
		return true
	}
	if wraps(by, name) { // one of several, and it is enough that one is in use
		return !slices.ContainsFunc(m.Deps, func(d *inventory.Dependency) bool {
			u := a.results[m].Uses[d.Name]
			return d.Name != name && wraps(by, d.Name) && len(u.Code)+len(u.Types)+len(u.Tests)+len(u.Other) > 0
		})
	}
	if slices.ContainsFunc(habits, func(h habit) bool { return h.names.MatchString(name) && slices.Contains(h.with, by) }) {
		return false // it is known what asks for it, and that isn't there
	}
	// NestJS and shared settings look for packages themselves. Jest only does
	// for settings in TypeScript, and that would have been seen.
	if strings.HasPrefix(by, "@nestjs/") || strings.Contains(by, "config") && by != "jest-config" || strings.Contains(by, "preset") || a.says(m, partsOf(name, by), configFile) != "" {
		return true
	}
	// import … from "@mui/x-date-pickers/AdapterDayjs"
	for _, part := range splitName.Split(strings.ToLower(name), -1) {
		if len(part) < 3 || part == "react" || part == "core" || part == "client" || part == "plugin" || part == path.Base(by) {
			continue
		}
		if strings.Contains(a.subpaths[by], part) {
			return true
		}
	}
	return false
}

var splitName = regexp.MustCompile(`[^a-z0-9]+`)

// ambient are types that no import shows: they describe what is simply there
// in a browser, a test or a tool.
var ambient = regexp.MustCompile(`^@types/(node|bun|deno|jest|mocha|jasmine\w*|chai|cypress|qunit|react|react-dom|react-native|jquery|jqueryui|bootstrap|lodash|underscore|leaflet|three|d3|vscode|electron|cordova.*|phonegap.*|chrome.*|firefox.*|webextension.*|google\..*|google-.*|googlemaps|googlepay|gtag\.js|gapi.*|grecaptcha|facebook.*|youtube.*|yt.*|spotify.*|twitch.*|telegram.*|stripe.*|paypal.*|applepayjs|office.*|sharepoint|dom-.*|w3c-.*|web|web-.*|web(gl|xr|rtc|gpu|usb|midi|speech|audio|assembly|vr|codecs|animations).*|wicg-.*|css-.*|offscreencanvas|audioworklet|serviceworker.*|service_worker.*|trusted-types|resize-observer-browser|requestidlecallback|navigator.*|emscripten|systemjs|requirejs|node-red|screeps|greasemonkey|tampermonkey|minimist-options|testing-library__.*|jest-.*|sinon.*|supertest-.*|.*-env|.*-global|.*-globals|mdx|swagger-schema-official|json-schema|estree|unist|hast|mdast|estree-jsx|prop-types)$`)

// ciCommand are commands that every computer of a CI service has. Packages
// with the same names exist as well.
var ciCommand = map[string]bool{"gh": true, "git": true, "docker": true, "node": true, "npm": true, "npx": true, "curl": true, "tar": true, "make": true, "aws": true, "az": true, "java": true, "go": true, "cp": true, "rm": true, "mkdir": true, "which": true}

// eslintKinds notes which packages have an ESLint config of the new kind and
// none of the old one.
func (a *analysis) eslintKinds() {
	flat, old := map[string]bool{}, map[string]bool{} // by folder, also those above
	mark := func(in map[string]bool, file string) {
		for d := folder(file); !in[d]; d = folder(d) {
			in[d] = true
		}
	}
	for _, f := range a.t.Files {
		if base := path.Base(f.Path); strings.HasPrefix(base, ".eslintrc") {
			mark(old, f.Path)
		} else if flatConfig.MatchString(base) {
			mark(flat, f.Path)
		}
	}
	for _, m := range a.byDir {
		a.flat[m] = flat[m.Dir] && !old[m.Dir]
	}
}
