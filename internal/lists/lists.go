// Package lists holds public lists that are built into PackGO. NOTICE: both
// come from MIT-licensed packages, see THIRD_PARTY_NOTICES.md.
package lists

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// popular.txt: the names of npm-high-impact 1.14.0, most used first.
//
//go:embed popular.txt
var popular string

// builtin.tsv: package, what replaces it, the first Node.js version with it
// and its documentation, from module-replacements 3.5.0.
//
//go:embed builtin.tsv
var builtin string

var ranks = sync.OnceValue(func() map[string]int {
	out := make(map[string]int, 24000)
	for name := range strings.Lines(popular) {
		out[strings.TrimSpace(name)] = len(out) + 1
	}
	return out
})

// Rank is a package's place among the most used ones of npm, 0 if it is not
// one of them.
func Rank(name string) int { return ranks()[name] }

// Builtin is what the platform offers instead of a package.
type Builtin struct{ Package, Instead, Since, URL string }

var builtins = sync.OnceValue(func() map[string]Builtin {
	out := map[string]Builtin{}
	for line := range strings.Lines(builtin) {
		if f := strings.Split(strings.TrimSpace(line), "\t"); len(f) == 4 {
			out[f[0]] = Builtin{f[0], f[1], f[2], f[3]}
		}
	}
	return out
})

// BuiltIn returns the replacement for a package, if there is one.
func BuiltIn(name string) (Builtin, bool) { b, ok := builtins()[name]; return b, ok }

const letters = "abcdefghijklmnopqrstuvwxyz0123456789-._"

// Similar returns the most used package whose name is one small mistake away:
// a letter too many, missing, wrong or swapped, or another separator.
func Similar(name string) (string, bool) {
	best, rank := "", 0
	try := func(s string) {
		if r := Rank(s); r > 0 && s != name && (rank == 0 || r < rank) {
			best, rank = s, r
		}
	}
	scope, base := "", name
	if i := strings.IndexByte(name, '/'); i > 0 {
		scope, base = name[:i+1], name[i+1:]
	}
	for i := range len(base) + 1 {
		if i < len(base) {
			try(scope + base[:i] + base[i+1:])
			if i+1 < len(base) {
				try(scope + base[:i] + base[i+1:i+2] + base[i:i+1] + base[i+2:])
			}
		}
		for _, c := range letters {
			try(scope + base[:i] + string(c) + base[i:])
			if i < len(base) {
				try(scope + base[:i] + string(c) + base[i+1:])
			}
		}
	}
	return best, rank > 0
}

// buildTools are packages that make, check or test a program and are not part
// of it. Many projects, such as those of Create React App, declare them as
// production packages all the same.
var buildTools = strings.Fields(`
	react-scripts react-app-rewired customize-cra @craco/* craco-* webpack webpack-cli webpack-dev-server webpack-merge webpack-bundle-analyzer *-webpack-plugin
	webpack-dev-middleware webpack-hot-middleware *-loader vite @vitejs/* vite-plugin-* rollup @rollup/* rollup-plugin-* rolldown parcel parcel-bundler @parcel/* esbuild esbuild-* tsup
	@babel/core @babel/cli @babel/preset-* @babel/plugin-* @babel/eslint-parser babel-cli babel-core babel-loader babel-jest babel-eslint babel-preset-* babel-plugin-*
	@swc/cli @swc/core @swc/jest typescript ts-loader ts-jest tslint @types/*
	eslint eslint-* @eslint/* @typescript-eslint/* prettier prettier-plugin-* stylelint stylelint-* jshint standard xo
	jest jest-* @jest/* mocha chai nyc c8 ava karma karma-* jasmine jasmine-* vitest @vitest/* cypress playwright @playwright/* @testing-library/* enzyme enzyme-* sinon supertest nock
	gulp gulp-* grunt grunt-* husky lint-staged nodemon concurrently npm-run-all cross-env rimraf semantic-release @semantic-release/* @commitlint/* standard-version
	postcss postcss-* autoprefixer cssnano sass node-sass less tailwindcss @tailwindcss/* laravel-mix
	@angular/cli @angular/compiler-cli @angular-devkit/* @vue/cli-* @vue/cli-service @storybook/* storybook storybook-* lerna nx @nx/* turbo
`)

// BuildTool reports whether a package only helps to build or test a program.
func BuildTool(name string) bool { return match(buildTools, name) }

// workshop are the build tools and development servers that packages of the
// running program bring along: "expo" is part of an app, "@expo/cli" is not.
// It is much shorter than buildTools, because some of those also work inside
// of programs: sanitize-html reads styles with postcss.
var workshop = strings.Fields(`
	@expo/cli @expo/metro @expo/metro-* @expo/config-plugins @expo/prebuild-config @expo/fingerprint @expo/package-manager @expo/dev-server @expo/devcert @expo/xcpretty @expo/image-utils @expo/spawn-async @expo/config @expo/env @expo/plist @expo/json-file @expo/osascript babel-preset-expo expo-modules-autolinking
	metro metro-* react-devtools-core @react-native/dev-middleware @react-native/debugger-frontend @react-native/community-cli-plugin @react-native/codegen @react-native/gradle-plugin @react-native/metro-*
	@react-native/babel-* @react-native-community/cli @react-native-community/cli-* react-scripts webpack-dev-server @angular/cli @vue/cli-service
`)

// Workshop reports whether a package is a tool of the developer even when a
// package of the running program asks for it.
func Workshop(name string) bool { return match(workshop, name) }

// serverOnly are the packages that the version for browsers of a package
// leaves out: its package.json replaces the files that load them ("browser",
// "exports"). Each entry was read there.
var serverOnly = map[string][]string{
	"axios":               {"follow-redirects", "form-data", "https-proxy-agent", "proxy-from-env"},
	"engine.io-client":    {"ws", "xmlhttprequest-ssl"},
	"@firebase/firestore": {"@grpc/grpc-js", "@grpc/proto-loader"},
	"@firebase/database":  {"faye-websocket"},
	"sockjs-client":       {"faye-websocket", "eventsource"},
	"cross-fetch":         {"node-fetch"},
	"isomorphic-fetch":    {"node-fetch"},
}

// ServerOnly reports whether parent needs child only outside of browsers.
func ServerOnly(parent, child string) bool { return slices.Contains(serverOnly[parent], child) }

func match(list []string, name string) bool {
	for _, p := range list {
		if before, after, ok := strings.Cut(p, "*"); ok {
			if strings.HasPrefix(name, before) && strings.HasSuffix(name, after) && len(name) > len(p)-1 {
				return true
			}
		} else if p == name {
			return true
		}
	}
	return false
}
