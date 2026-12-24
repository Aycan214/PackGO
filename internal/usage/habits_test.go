package usage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/project"
)

// lock writes a package-lock.json for the listed packages. An entry looks
// like "name@1.2.3", and more can follow: "dep:x", "peer:x", "maybe:x" for an
// optional peer and "bin:x".
func lock(deps map[string]string, entries ...string) string {
	pkgs := map[string]any{"": map[string]any{"name": "t", "dependencies": deps}}
	for _, e := range entries {
		f := strings.Fields(e)
		i := strings.LastIndexByte(f[0], '@')
		p := map[string]any{"version": f[0][i+1:], "resolved": "https://registry.npmjs.org/x/-/x.tgz"}
		put := func(key, name string, v any) {
			m, _ := p[key].(map[string]any)
			if m == nil {
				m = map[string]any{}
				p[key] = m
			}
			m[name] = v
		}
		for _, x := range f[1:] {
			kind, name, _ := strings.Cut(x, ":")
			switch kind {
			case "dep":
				put("dependencies", name, "*")
			case "peer":
				put("peerDependencies", name, "*")
			case "maybe":
				put("peerDependencies", name, "*")
				put("peerDependenciesMeta", name, map[string]any{"optional": true})
			case "bin":
				put("bin", name, "x.js")
			}
		}
		pkgs["node_modules/"+f[0][:i]] = p
	}
	out, _ := json.Marshal(map[string]any{"name": "t", "lockfileVersion": 3, "packages": pkgs})
	return string(out)
}

// npm writes the package.json and lock file for some packages.
func npm(scripts string, entries ...string) map[string]string {
	deps := map[string]string{}
	var listed []string
	for _, e := range entries {
		name := strings.Fields(e)[0]
		if name, sub := strings.CutPrefix(name, "~"); sub { // only another one brings it
			listed = append(listed, name+e[len(name)+1:])
			continue
		}
		i := strings.LastIndexByte(name, '@')
		deps[name[:i]] = name[i+1:]
		listed = append(listed, e)
	}
	d, _ := json.Marshal(deps)
	return map[string]string{
		"package.json":      `{"name": "t", "scripts": {` + scripts + `}, "dependencies": ` + string(d) + `}`,
		"package-lock.json": lock(deps, listed...),
		"src/index.js":      "",
	}
}

func with(files map[string]string, more ...string) map[string]string {
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = more[i+1]
	}
	return files
}

// Packages that tools load by themselves are left alone if the project has
// the tool and what tells it to; otherwise nobody names them.
func TestHabits(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		of    string
		want  Verdict
	}{
		"plugin that nothing names":          {npm("", "eslint-plugin-prettier@5.0.0"), "eslint-plugin-prettier", Unused},
		"loader without webpack settings":    {npm("", "url-loader@4.0.0"), "url-loader", Unused},
		"font that nothing names":            {npm("", "@fontsource-variable/fraunces@5.0.0"), "@fontsource-variable/fraunces", Unused},
		"module of an Expo app":              {with(npm(`"start": "expo start"`, "expo@50.0.0 bin:expo", "expo-crypto@12.0.0"), "app.json", `{"expo": {}}`), "expo-crypto", Unused},
		"system ui of an Expo app":           {with(npm(`"start": "expo start"`, "expo@50.0.0 bin:expo", "expo-system-ui@2.0.0"), "app.json", `{"expo": {"userInterfaceStyle": "automatic"}}`), "expo-system-ui", Used},
		"karma finds its plugins":            {with(npm(`"test": "ng test"`, "karma@6.0.0", "karma-coverage@2.0.0"), "karma.conf.js", "module.exports = c => c.set({frameworks: ['jasmine']})"), "karma-coverage", Unclear},
		"karma plugin without karma":         {npm("", "karma-coverage@2.0.0"), "karma-coverage", Unused},
		"grunt task that is never loaded":    {with(npm("", "grunt@1.0.0", "grunt-contrib-copy@1.0.0"), "Gruntfile.js", "module.exports = g => g.registerTask('default', [])"), "grunt-contrib-copy", Unused},
		"grunt tasks loaded at once":         {with(npm("", "grunt@1.0.0", "grunt-contrib-copy@1.0.0", "load-grunt-tasks@5.0.0"), "Gruntfile.js", "require('load-grunt-tasks')(grunt)"), "grunt-contrib-copy", Unclear},
		"prettier 2 finds its plugins":       {with(npm("", "prettier@2.8.0", "prettier-plugin-organize-imports@3.0.0"), ".prettierrc", "{}"), "prettier-plugin-organize-imports", Unclear},
		"prettier 3 has to be told":          {with(npm("", "prettier@3.1.0", "prettier-plugin-organize-imports@3.0.0"), ".prettierrc", "{}"), "prettier-plugin-organize-imports", Unused},
		"driver of the database":             {with(npm("", "typeorm@0.3.0", "pg@8.0.0"), "src/db.js", "import {DataSource} from 'typeorm'; new DataSource({type: 'postgres'})"), "pg", Used},
		"driver of another database":         {with(npm("", "typeorm@0.3.0", "sqlite3@5.0.0"), "src/db.js", "import {DataSource} from 'typeorm'; new DataSource({type: 'postgres'})"), "sqlite3", Unused},
		"driver of a tool nobody uses":       {with(npm("", "typeorm@0.3.0", "pg@8.0.0"), "src/db.js", "const type = 'postgres'"), "pg", ProbablyUnused},
		"webpack without its command":        {npm(`"build": "next build"`, "next@14.0.0 bin:next", "webpack-cli@5.0.0 bin:webpack-cli peer:webpack", "webpack@5.0.0 bin:webpack"), "webpack-cli", Unused},
		"what only that needs":               {npm(`"build": "next build"`, "next@14.0.0 bin:next", "webpack-cli@5.0.0 bin:webpack-cli peer:webpack", "webpack@5.0.0 bin:webpack"), "webpack", ProbablyUnused},
		"webpack with its command":           {npm(`"build": "webpack --mode production"`, "webpack-cli@5.0.0 bin:webpack-cli peer:webpack", "webpack@5.0.0 bin:webpack"), "webpack-cli", Used},
		"dev server that nobody starts":      {npm(`"build": "webpack --mode production"`, "webpack-dev-server@5.0.0 bin:webpack-dev-server", "webpack@5.0.0 bin:webpack"), "webpack-dev-server", Unused},
		"dev server":                         {npm(`"start": "webpack serve"`, "webpack-dev-server@5.0.0 bin:webpack-dev-server", "webpack@5.0.0 bin:webpack"), "webpack-dev-server", Used},
		"browser of the tests":               {with(npm(`"test": "vitest"`, "vitest@1.0.0 bin:vitest", "jsdom@24.0.0"), "vitest.config.js", "export default {test: {environment: 'jsdom'}}"), "jsdom", Used},
		"tests without a browser":            {with(npm(`"test": "vitest"`, "vitest@1.0.0 bin:vitest", "jsdom@24.0.0"), "vitest.config.js", "export default {test: {environment: 'node'}}"), "jsdom", Unused},
		"helpers of TypeScript":              {with(npm("", "tslib@2.0.0"), "tsconfig.json", `{"compilerOptions": {"importHelpers": true}}`), "tslib", Used},
		"helpers that are not asked for":     {with(npm("", "tslib@2.0.0"), "tsconfig.json", `{"compilerOptions": {}}`), "tslib", ProbablyUnused},
		"polyfills by Babel":                 {with(npm("", "core-js@3.0.0"), "babel.config.js", "module.exports = {presets: [['x', {useBuiltIns: 'usage', corejs: 3}]]}"), "core-js", Unclear},
		"polyfills that nobody loads":        {npm("", "core-js@3.0.0"), "core-js", ProbablyUnused},
		"icons by their prefix":              {with(npm("", "@iconify-json/lucide@1.0.0"), "src/a.js", "let x = 'i-lucide-house'"), "@iconify-json/lucide", Unclear},
		"icons that are imported":            {with(npm("", "@iconify-json/simple-icons@1.0.0"), "src/a.js", "import X from '~icons/simple-icons/github'"), "@iconify-json/simple-icons", Used},
		"icons of another set":               {with(npm("", "@iconify-json/lucide@1.0.0"), "src/a.js", "let x = 'i-mdi-house'"), "@iconify-json/lucide", Unused},
		"program for one kind of computer":   {npm("", "lightningcss-linux-x64-gnu@1.0.0"), "lightningcss-linux-x64-gnu", Unclear},
		"plugin of shared settings":          {with(npm("", "eslint@8.0.0 bin:eslint", "eslint-config-erb@4.0.0 dep:eslint-plugin-compat", "eslint-plugin-compat@4.0.0"), ".eslintrc.js", "module.exports = {extends: 'erb'}"), "eslint-plugin-compat", Unclear},
		"Parcel and files of the kind":       {with(npm(`"build": "parcel build"`, "parcel@2.0.0 bin:parcel", "@parcel/transformer-elm@2.0.0"), "src/a.elm", "x"), "@parcel/transformer-elm", Unclear},
		"Parcel without files of the kind":   {npm(`"build": "parcel build"`, "parcel@2.0.0 bin:parcel", "@parcel/transformer-elm@2.0.0"), "@parcel/transformer-elm", Unused},
		"settings of the tests in TS":        {with(npm(`"test": "jest"`, "jest@29.0.0 bin:jest", "ts-node@10.0.0 bin:ts-node"), "jest.config.ts", "export default {}"), "ts-node", Used},
		"only one of them reads settings":    {with(npm("", "ts-node@10.0.0 bin:ts-node", "sucrase@3.0.0 bin:sucrase"), "webpack.config.ts", "export default {}"), "sucrase", Unused},
		"runtime of the code a tool makes":   {with(npm("", "@protobuf-ts/plugin@2.0.0 bin:protoc-gen-ts", "@protobuf-ts/runtime@2.0.0"), "gen.js", "run(`protoc --ts_out=${out}`)"), "@protobuf-ts/runtime", Unclear},
		"plugin of protoc in a script":       {with(npm("", "@protobuf-ts/plugin@2.0.0 bin:protoc-gen-ts"), "gen.sh", "protoc --ts_out=src a.proto"), "@protobuf-ts/plugin", Used},
		"plugin of protoc in code":           {with(npm("", "@protobuf-ts/plugin@2.0.0 bin:protoc-gen-ts"), "gen.js", "run(`protoc --ts_out=${out}`)"), "@protobuf-ts/plugin", Unclear},
		"command that another one brings":    {npm(`"img": "imagemin a.png"`, "imagemin-cli@7.0.0 bin:imagemin dep:imagemin", "imagemin@8.0.0"), "imagemin", Unused},
		"command of the CI computer":         {with(npm("", "gh@2.0.0 bin:gh"), ".github/workflows/x.yml", "jobs:\n  a:\n    steps:\n      - run: gh pr create\n"), "gh", ProbablyUnused},
		"generator in a Prisma schema":       {with(npm("", "prisma-docs-generator@0.8.0 bin:prisma-docs-generator"), "prisma/schema.prisma", "generator docs {\n  provider = \"node node_modules/prisma-docs-generator\"\n}"), "prisma-docs-generator", Used},
		"script without an extension":        {with(npm("", "commander@9.0.0"), "bin/fix", "#!/usr/bin/env node\nconst c = require('commander')\n"), "commander", Used},
		"server entry of React Router":       {with(npm(`"build": "react-router build"`, "@react-router/dev@7.0.0 bin:react-router dep:@react-router/node", "@react-router/node@7.0.0"), "app/root.jsx", ""), "@react-router/node", Used},
		"server entry of the app's own":      {with(npm(`"build": "react-router build"`, "@react-router/dev@7.0.0 bin:react-router dep:@react-router/node", "@react-router/node@7.0.0"), "app/entry.server.jsx", ""), "@react-router/node", Unused},
		"pages of Docusaurus":                {npm(`"build": "docusaurus build"`, "@docusaurus/core@3.4.0 bin:docusaurus dep:@docusaurus/mdx-loader", "~@docusaurus/mdx-loader@3.4.0 dep:@mdx-js/react", "@mdx-js/react@3.0.0"), "@mdx-js/react", Used},
		"runtime that the generator has":     {with(npm("", "@protobuf-ts/plugin@2.0.0 bin:protoc-gen-ts dep:@protobuf-ts/runtime", "@protobuf-ts/runtime@2.0.0"), "gen.js", "run(`protoc --ts_out=${out}`)"), "@protobuf-ts/runtime", Unclear},
		"minifier that Vite is told to use":  {with(npm(`"build": "vite build"`, "vite@5.0.0 bin:vite maybe:terser", "terser@5.0.0 bin:terser"), "vite.config.js", "export default {build: {minify: 'terser'}}"), "terser", Used},
		"minifier that Vite can use":         {with(npm(`"build": "vite build"`, "vite@5.0.0 bin:vite maybe:terser", "terser@5.0.0 bin:terser"), "vite.config.js", "export default {}"), "terser", ProbablyUnused},
		"tests of Angular in Vitest":         {with(npm("", "@angular/build@21.0.0", "vitest@4.0.0 bin:vitest", "jsdom@27.0.0"), "angular.json", `{"test": {"builder": "@angular/build:unit-test", "options": {"runner": "vitest"}}}`), "jsdom", Used},
		"the same with another browser":      {with(npm("", "@angular/build@21.0.0", "vitest@4.0.0 bin:vitest", "happy-dom@20.0.0"), "angular.json", `{"test": {"builder": "@angular/build:unit-test"}}`), "happy-dom", Used},
		"no tests in Angular":                {with(npm("", "@angular/build@21.0.0", "vitest@4.0.0 bin:vitest", "jsdom@27.0.0"), "angular.json", `{"build": {"builder": "@angular/build:application"}}`), "jsdom", Unused},
		"script asks oxlint for types":       {npm(`"lint": "oxlint --type-aware src"`, "oxlint@1.0.0 bin:oxlint maybe:oxlint-tsgolint", "oxlint-tsgolint@7.0.0"), "oxlint-tsgolint", Used},
		"settings ask oxlint for types":      {with(npm(`"lint": "oxlint"`, "oxlint@1.0.0 bin:oxlint maybe:oxlint-tsgolint", "oxlint-tsgolint@7.0.0"), ".oxlintrc.json", `{"options": {"typeAware": true}}`), "oxlint-tsgolint", Used},
		"nobody asks oxlint for types":       {with(npm(`"lint": "oxlint"`, "oxlint@1.0.0 bin:oxlint maybe:oxlint-tsgolint", "oxlint-tsgolint@7.0.0"), ".oxlintrc.json", `{"rules": {}}`), "oxlint-tsgolint", ProbablyUnused},
		"settings that a package hands out":  {with(npm(`"lint": "oxlint"`, "oxlint@1.0.0 bin:oxlint maybe:oxlint-tsgolint", "oxlint-tsgolint@7.0.0", "@x/oxlint-config@1.0.0"), "oxlint.config.ts", "import { defineConfig } from '@x/oxlint-config'\nexport default defineConfig()"), "oxlint-tsgolint", Unclear},
		"browser from settings of a package": {with(npm(`"test": "vitest"`, "vitest@1.0.0 bin:vitest", "jsdom@24.0.0", "@x/vitest-config@1.0.0"), "vitest.config.ts", "import base from '@x/vitest-config'\nexport default base"), "jsdom", Unclear},
		"settings with a plugin of the tool": {with(npm(`"test": "vitest"`, "vitest@1.0.0 bin:vitest", "jsdom@24.0.0", "@vitejs/plugin-react@4.0.0"), "vitest.config.ts", "import react from '@vitejs/plugin-react'\nexport default {plugins: [react()]}"), "jsdom", Unused},
		"plugin of a part of the settings":   {with(npm(`"lint": "eslint"`, "eslint@9.0.0 bin:eslint", "@x/eslint-config@1.0.0", "eslint-plugin-mocha@11.0.0"), "eslint.config.js", "import mocha from '@x/eslint-config/mocha.js'\nexport default [...mocha]"), "eslint-plugin-mocha", Used},
		"scoped plugin of such a part":       {with(npm(`"lint": "eslint"`, "eslint@9.0.0 bin:eslint", "@x/eslint-config@1.0.0", "@vitest/eslint-plugin@1.0.0"), "eslint.config.js", "import x from '@x/eslint-config/flat/vitest'\nexport default [...x]"), "@vitest/eslint-plugin", Used},
		"the settings bring that plugin":     {with(npm(`"lint": "eslint"`, "eslint@9.0.0 bin:eslint", "@x/eslint-config@1.0.0 dep:eslint-plugin-mocha", "eslint-plugin-mocha@11.0.0"), "eslint.config.js", "import mocha from '@x/eslint-config/mocha.js'\nexport default [...mocha]"), "eslint-plugin-mocha", Unused},
		"another part of the settings":       {with(npm(`"lint": "eslint"`, "eslint@9.0.0 bin:eslint", "@x/eslint-config@1.0.0", "eslint-plugin-mocha@11.0.0"), "eslint.config.js", "import x from '@x/eslint-config/module.js'\nexport default [...x]"), "eslint-plugin-mocha", Unused},
		"settings that are all comment":      {with(npm("", "jest@27.0.0 bin:jest"), "jest.config.js", "// module.exports = {\n//   testEnvironment: 'jsdom',\n// }\n"), "jest", Unused},
		"filter with the name of a package":  {with(npm("", "slugify@1.0.0"), "config/filters.js", "module.exports = c => ({slugify: c.getFilter('slugify')})"), "slugify", ProbablyUnused},
		"decorators that tsup compiles":      {with(npm(`"build": "tsup"`, "tsup@8.0.0 bin:tsup", "@swc/core@1.0.0"), "tsconfig.json", `{"compilerOptions": {"emitDecoratorMetadata": true}}`), "@swc/core", Unclear},
		"decorators without such a tool":     {with(npm("", "@swc/core@1.0.0"), "tsconfig.json", `{"compilerOptions": {"emitDecoratorMetadata": true}}`), "@swc/core", Unused},
		"command in a script of Python":      {with(npm("", "odiff-bin@4.0.0 bin:odiff"), "tool/compare.py", "x = subprocess.run(\n"+strings.Repeat(" ", 60)+"[\n"+strings.Repeat(" ", 64)+"\"odiff\",\n    a, b])"), "odiff-bin", Unclear},
		"command of the computer in Python":  {with(npm("", "gh@2.0.0 bin:gh"), "tool/x.py", `subprocess.run(["gh", *args])`), "gh", ProbablyUnused},
		"service in Docker":                  {with(npm("", "redis@4.0.0"), "docker-compose.yml", "services:\n  redis:\n    image: redis\n"), "redis", ProbablyUnused},
		"comment in a Dockerfile":            {with(npm("", "global@4.0.0"), "Dockerfile", "FROM node\n# install more global modules\n"), "global", Unused},
		"text of a page":                     {with(npm("", "styled-jsx@5.0.0"), "src/a.jsx", "export default () => <p>styled-jsx</p>"), "styled-jsx", ProbablyUnused},
		"helpers of a published package":     {map[string]string{"package.json": `{"name": "t", "version": "1.0.0", "main": "build/index.js", "files": ["build"], "dependencies": {"@babel/runtime": "7"}}`, "src/index.js": ""}, "@babel/runtime", Unclear},
		"parts of size-limit":                {npm(`"size": "size-limit"`, "size-limit@9.0.0 bin:size-limit", "@size-limit/preset-big-lib@9.0.0"), "@size-limit/preset-big-lib", Used},
		"parts of size-limit, unused":        {npm("", "@size-limit/preset-big-lib@9.0.0"), "@size-limit/preset-big-lib", Unused},
		"command of Lerna-Lite":              {with(npm("", "@lerna-lite/cli@4.0.0 bin:lerna", "@lerna-lite/exec@4.0.0"), "lerna.json", "{}"), "@lerna-lite/exec", Unclear},
		"plugin that Nx's settings load":     {with(npm(`"lint": "eslint ."`, "eslint@8.0.0 bin:eslint", "@nx/eslint-plugin@17.0.0", "@typescript-eslint/eslint-plugin@6.0.0"), ".eslintrc.json", `{"plugins": ["@nx"], "extends": ["plugin:@nx/typescript"]}`), "@typescript-eslint/eslint-plugin", Used},
		"what Nx reads its settings with":    {with(npm(`"build": "nx build"`, "nx@17.0.0 bin:nx maybe:@swc-node/register", "@swc-node/register@1.0.0"), "jest.config.ts", "export default {}"), "@swc-node/register", Unclear},
		"editor for the tests":               {npm(`"test": "vscode-test"`, "@vscode/test-cli@0.0.10 bin:vscode-test", "@vscode/test-electron@3.0.0"), "@vscode/test-electron", Used},
		"coverage that Storybook asks for":   {with(npm(`"dev": "storybook dev"`, "storybook@9.0.0 bin:storybook", "@storybook/addon-vitest@9.0.0", "@vitest/coverage-v8@3.0.0"), ".storybook/main.js", "export default {addons: ['@storybook/addon-vitest']}"), "@vitest/coverage-v8", Unclear},
		"preset of a changelog":              {npm(`"changelog": "conventional-changelog -p angular -i CHANGELOG.md"`, "conventional-changelog@8.0.0 bin:conventional-changelog", "conventional-changelog-angular@9.0.0"), "conventional-changelog-angular", Unclear},
		"plugin of a registry":               {with(npm(`"registry": "verdaccio"`, "verdaccio@6.0.0 bin:verdaccio", "verdaccio-auth-memory@14.0.0"), "scripts/verdaccio.yaml", "auth:\n  auth-memory:\n    users: {}\n"), "verdaccio-auth-memory", Used},
		"headers of a native module":         {with(npm("", "node-addon-api@8.0.0"), "binding.gyp", `{"targets": [{"include_dirs": ["<!(node -p \"require('node-addon-api').include\")"]}]}`), "node-addon-api", Used},
		"mocha next to another test script":  {with(npm(`"test": "node ./out/runTest.js"`, "mocha@10.0.0 bin:mocha"), "test/a.js", "describe('x', () => {})"), "mocha", ProbablyUnused},
	} {
		r := analyze(t, c.files)
		if got := r.Uses[c.of].Verdict; got != c.want {
			t.Errorf("%s: verdict %d (%s %v), want %d", name, got, r.Uses[c.of].Reason, r.Uses[c.of].Args, c.want)
		}
	}
}

// In a flat ESLint config a plugin has to be imported. A rule that has its
// name in front only shows that some package brings the plugin along.
func TestFlatConfig(t *testing.T) {
	for text, want := range map[string]Verdict{
		"import ts from 'typescript-eslint'; export default [ts.configs.recommended, {rules: {'@typescript-eslint/no-x': 0}}]":                            Unused,
		"import {FlatCompat} from '@eslint/eslintrc'; const c = new FlatCompat(); export default [...c.extends('plugin:@typescript-eslint/recommended')]": Used,
	} {
		r := analyze(t, with(npm("", "eslint@9.0.0 bin:eslint", "typescript-eslint@8.0.0 dep:@typescript-eslint/eslint-plugin", "@typescript-eslint/eslint-plugin@8.0.0"), "eslint.config.mjs", text))
		if got := r.Uses["@typescript-eslint/eslint-plugin"].Verdict; got != want {
			t.Errorf("%s: verdict %d, want %d", text, got, want)
		}
	}
}

// A name in a string is only a hint if the string can mean the package.
func TestWords(t *testing.T) {
	sample := "export const page = `\n  import chalk from 'chalk'\n  import x from 'left-pad'\n`\n"
	for name, c := range map[string]struct {
		dep, file, text string
		want            Verdict
	}{
		"value with the name of a package":  {"resend", "src/a.js", "let provider = 'resend'", ProbablyUnused},
		"the same in data":                  {"resend", "db/snapshot.json", `{"type": "resend"}`, ProbablyUnused},
		"argument of something that loads":  {"chalk", "src/a.js", "loadTool('chalk')", Unclear},
		"command that code runs":            {"nodemon", "src/a.js", "spawn('nodemon', ['x'])", Unclear},
		"code inside a string":              {"left-pad", "src/a.js", sample, ProbablyUnused},
		"code inside a string of a test":    {"left-pad", "src/a.test.js", sample, Unclear},
		"module without types":              {"d3-contour", "src/global.d.ts", "declare module 'd3-contour'", ProbablyUnused},
		"module without types, imported":    {"d3-contour", "src/a.ts", "declare module 'd3-contour'; import 'd3-contour'", Used},
		"result of a build with a checksum": {"left-pad", "dist/index.bada3e25.js", "load('left-pad')", Unused},
	} {
		r := analyze(t, with(map[string]string{"package.json": `{"name": "t", "dependencies": {"` + c.dep + `": "1"}}`, "src/index.js": ""}, c.file, c.text))
		if got := r.Uses[c.dep].Verdict; got != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, got, r.Uses[c.dep].Reason, c.want)
		}
	}
}

func TestTypes(t *testing.T) {
	typed := Options{Facts: func(p *inventory.Package) (Known, bool) {
		return Known{Types: p.Name == "eslint" || p.Name == "webpack" || p.Name == "jest", Stub: p.Name == "@types/xlsx"}, true
	}}
	for name, c := range map[string]struct {
		files map[string]string
		of    string
		want  Verdict
	}{
		"nobody imports the package":           {npm("", "@types/shortid@1.0.0"), "@types/shortid", ProbablyUnused},
		"what is simply there in a browser":    {npm("", "@types/offscreencanvas@1.0.0"), "@types/offscreencanvas", Unclear},
		"the package has types":                {with(npm("", "eslint@9.10.0", "@types/eslint@9.0.0"), "src/a.ts", "import 'eslint'"), "@types/eslint", ProbablyUnused},
		"a name that starts with web":          {with(npm("", "webpack@5.0.0", "@types/webpack@5.0.0"), "src/a.ts", "import {Configuration} from 'webpack'"), "@types/webpack", ProbablyUnused},
		"the package has types, but no others": {with(npm("", "jest@29.0.0", "@types/jest@29.0.0"), "src/a.test.ts", "import 'jest'"), "@types/jest", Used},
		"an empty package":                     {with(npm("", "@types/xlsx@0.0.36"), "src/a.ts", "let x"), "@types/xlsx", ProbablyUnused},
		"types that the code imports":          {with(npm("", "@types/estree@1.0.0"), "src/a.ts", "import type {Node} from 'estree'"), "@types/estree", Used},
	} {
		r := analyzeWith(t, c.files, typed)[""]
		if got := r.Uses[c.of].Verdict; got != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, got, r.Uses[c.of].Reason, c.want)
		}
	}
}

// Optional peers: something in the project has to ask for them.
func TestOptionalPeers(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		of    string
		want  Verdict
	}{
		"nobody asks":                     {with(npm("", "nuqs@2.0.0 maybe:react-router-dom", "react-router-dom@6.0.0"), "src/a.js", "import 'nuqs/adapters/next'"), "react-router-dom", ProbablyUnused},
		"an import asks":                  {with(npm("", "nuqs@2.0.0 maybe:react-router-dom", "react-router-dom@6.0.0"), "src/a.js", "import 'nuqs/adapters/react-router/v6'"), "react-router-dom", Unclear},
		"settings ask":                    {with(npm("", "@docusaurus/core@3.10.0 maybe:@docusaurus/faster", "@docusaurus/faster@3.10.0"), "src/a.js", "import '@docusaurus/core'", "docusaurus.config.js", "module.exports = {future: {v4: {fasterByDefault: true}}}"), "@docusaurus/faster", Unclear},
		"settings do not":                 {with(npm("", "@docusaurus/core@3.10.0 maybe:@docusaurus/faster", "@docusaurus/faster@3.10.0"), "src/a.js", "import '@docusaurus/core'", "docusaurus.config.js", "module.exports = {}"), "@docusaurus/faster", ProbablyUnused},
		"a framework looks":               {with(npm("", "@nestjs/apollo@13.0.0 maybe:@as-integrations/express5", "@as-integrations/express5@1.0.0"), "src/a.js", "import '@nestjs/apollo'"), "@as-integrations/express5", Unclear},
		"settings that Jest itself reads": {with(npm(`"test": "jest"`, "jest@29.0.0 bin:jest", "jest-config@29.0.0 maybe:ts-node", "ts-node@10.0.0 bin:ts-node"), "src/a.test.js", "import {defaults} from 'jest-config'", "jest.config.js", ""), "ts-node", ProbablyUnused},
		"a word that says nothing":        {with(npm("", "@swc/core@1.0.0 maybe:@swc/helpers", "@swc/helpers@0.5.0"), "src/a.js", "import '@swc/core'", "vite.config.js", "alias: {helpers: './src/helpers'}"), "@swc/helpers", ProbablyUnused},
		"it acts by itself":               {with(npm("", "ws@8.0.0 maybe:bufferutil", "bufferutil@4.0.0"), "src/a.js", "import 'ws'"), "bufferutil", Used},
		"it is named after what it wraps": {with(npm("", "playwright-extra@4.0.0 maybe:playwright maybe:playwright-core", "playwright@1.0.0 bin:playwright"), "src/a.js", "import 'playwright-extra'"), "playwright", Used},
		"the core of what it wraps":       {with(npm("", "playwright-extra@4.0.0 maybe:playwright maybe:playwright-core", "playwright-core@1.0.0"), "src/a.js", "import 'playwright-extra'"), "playwright-core", Used},
		"one of the two is enough":        {with(npm("", "playwright-extra@4.0.0 maybe:playwright maybe:playwright-core", "playwright-core@1.0.0", "playwright@1.0.0"), "src/a.js", "import 'playwright-extra'; import 'playwright'"), "playwright-core", ProbablyUnused},
		"what wraps it is not used":       {with(npm("", "playwright-extra@4.0.0 maybe:playwright maybe:playwright-core", "playwright@1.0.0 bin:playwright"), "src/a.js", ""), "playwright", ProbablyUnused},
		"two that it can wrap":            {with(npm("", "playwright-extra@4.0.0 maybe:playwright maybe:playwright-core", "playwright-core@1.0.0", "playwright@1.0.0"), "src/a.js", "import 'playwright-extra'"), "playwright", Unclear},
		"styles of a design":              {with(npm("", "@mui/material@5.0.0 maybe:@emotion/styled", "@emotion/styled@11.0.0"), "src/a.js", "import '@mui/material'"), "@emotion/styled", Used},
	} {
		r := analyze(t, c.files)
		if got := r.Uses[c.of].Verdict; got != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, got, r.Uses[c.of].Reason, c.want)
		}
	}
}

// What another part of the project names says little about this one.
func TestOtherParts(t *testing.T) {
	root := `{"name": "t", "workspaces": ["packages/*"]}`
	for name, c := range map[string]struct {
		files map[string]string
		want  Verdict
	}{
		"an app uses a package that declares it": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1", "next": "1", "b": "workspace:*"}}`, "packages/a/x.js": "import 'b'",
			"packages/b/package.json": `{"name": "b", "dependencies": {"left-pad": "1"}}`, "packages/b/x.js": "import 'left-pad'"}, ProbablyUnused},
		"an app for phones has to list it": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1", "react-native": "1", "b": "workspace:*"}}`, "packages/a/x.js": "import 'b'",
			"packages/b/package.json": `{"name": "b", "dependencies": {"left-pad": "1"}}`, "packages/b/x.js": "import 'left-pad'"}, Unclear},
		"the other one does not declare it": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1"}}`, "packages/a/x.js": "",
			"packages/b/package.json": `{"name": "b"}`, "packages/b/x.js": "import 'left-pad'"}, Unclear},
		"an app whose build leaves packages out": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1", "esbuild": "1", "b": "workspace:*"}}`, "packages/a/x.js": "import 'b'",
			"packages/a/esbuild.config.js": "build({external: Object.keys(pkg.dependencies)})", "packages/b/package.json": `{"name": "b", "dependencies": {"left-pad": "1"}}`, "packages/b/x.js": "import 'left-pad'"}, Unclear},
		"the other one can't have it with pnpm": {map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\n", "packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1"}}`, "packages/a/x.js": "",
			"packages/b/package.json": `{"name": "b"}`, "packages/b/x.js": "import 'left-pad'"}, ProbablyUnused},
		"the other one can have it with a setting of pnpm": {map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\n", ".npmrc": "shamefully-hoist=true\n", "packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1"}}`, "packages/a/x.js": "",
			"packages/b/package.json": `{"name": "b"}`, "packages/b/x.js": "import 'left-pad'"}, Unclear},
		"the other one can't have it, and lies under the root": {map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\n", "packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1"}}`, "packages/a/x.js": "",
			"tests/x.js": "import 'left-pad'"}, ProbablyUnused},
		"tests of the other one write into it": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1"}}`, "packages/a/x.js": "",
			"packages/b/package.json": `{"name": "b"}`, "packages/b/x.test.js": "write(`\n  import 'left-pad'\n`)"}, Unclear},
		"settings of the other one": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1", "esbuild": "1", "b": "workspace:*"}}`, "packages/a/x.js": "import 'b'",
			"packages/a/esbuild.config.js": "build({external: ['x']})", "packages/b/package.json": `{"name": "b"}`, "packages/b/.eslintrc.js": "module.exports = {extends: ['left-pad']}"}, Unused},
		"the other one only names it": {map[string]string{"packages/a/package.json": `{"name": "a", "dependencies": {"left-pad": "1"}}`, "packages/a/x.js": "",
			"packages/b/package.json": `{"name": "b"}`, "packages/b/x.js": "let x = 'left-pad'"}, Unused},
	} {
		c.files["package.json"] = root
		if got := analyzeAll(t, c.files)["packages/a"].Uses["left-pad"]; got.Verdict != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, got.Verdict, got.Reason, c.want)
		}
	}
	// Settings can come from a package of the project, and what they only name
	// the tool looks for next to the app.
	const app = `{"name": "a", "dependencies": {"left-pad": "1", "next": "1", "@x/css": "workspace:*", "eslint": "8"}}`
	for name, c := range map[string]struct {
		files map[string]string
		want  Verdict
	}{
		"handed on by its settings": {map[string]string{"packages/a/postcss.config.mjs": "import { x } from '@x/css/postcss'\nexport default x", "packages/b/postcss.config.js": "export const x = {plugins: {'left-pad': {}}}"}, Used},
		"by a file of any name":     {map[string]string{"packages/a/.eslintrc.js": "module.exports = {extends: ['@x/css/next']}", "packages/b/next.js": "module.exports = {extends: ['left-pad']}"}, Used},
		"by its main file":          {map[string]string{"packages/a/.eslintrc.js": "module.exports = {extends: ['@x/css']}", "packages/b/index.js": "module.exports = {extends: ['left-pad']}"}, Used},
		"by a path":                 {map[string]string{"packages/a/postcss.config.cjs": "module.exports = require('../b/postcss.config')", "packages/b/postcss.config.js": "module.exports = {plugins: {'left-pad': {}}}"}, Used},
		"by settings of JSON":       {map[string]string{"packages/a/.eslintrc.json": `{"extends": "@x/css/base.json"}`, "packages/b/base.json": `{"plugins": ["left-pad"]}`}, Used},
		"only by code":              {map[string]string{"packages/a/y.js": "import '@x/css/postcss'", "packages/b/postcss.config.js": "export const x = {plugins: {'left-pad': {}}}"}, Unused},
		"another file names it":     {map[string]string{"packages/a/postcss.config.mjs": "import { x } from '@x/css/postcss'\nexport default x", "packages/b/postcss.config.js": "export const x = {}", "packages/b/babel.config.js": "module.exports = {plugins: ['left-pad']}"}, Unused},
		"imported over there":       {map[string]string{"packages/a/eslint.config.mjs": "import x from '@x/css/next'\nexport default x", "packages/b/next.js": "import p from 'left-pad'\nexport default [{plugins: {p}}]"}, ProbablyUnused},
	} {
		c.files["package.json"], c.files["packages/a/package.json"], c.files["packages/a/x.js"] = root, app, ""
		c.files["packages/b/package.json"] = `{"name": "@x/css", "dependencies": {"left-pad": "1"}}`
		if got := analyzeAll(t, c.files)["packages/a"].Uses["left-pad"]; got.Verdict != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, got.Verdict, got.Reason, c.want)
		}
	}
	// What a package in the root expects, it finds in the root.
	peers := map[string]string{"package.json": `{"name": "t", "workspaces": ["packages/*"], "dependencies": {"env": "1.0.0", "zod": "3.0.0"}}`, "x.js": "import 'env'",
		"packages/a/package.json": `{"name": "a", "dependencies": {"zod": "3.0.0"}}`, "packages/a/x.js": "",
		"package-lock.json": `{"name": "t", "lockfileVersion": 3, "packages": {"": {"name": "t", "workspaces": ["packages/*"], "dependencies": {"env": "1.0.0", "zod": "3.0.0"}}, "packages/a": {"name": "a", "dependencies": {"zod": "3.0.0"}},
			"node_modules/a": {"resolved": "packages/a", "link": true}, "node_modules/env": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x.tgz", "peerDependencies": {"zod": "*"}}, "node_modules/zod": {"version": "3.0.0", "resolved": "https://registry.npmjs.org/x/-/x.tgz"}}}`}
	all := analyzeAll(t, peers)
	if u := all["packages/a"].Uses["zod"]; u.Verdict != Unused || all[""].Uses["zod"].Verdict != Used {
		t.Errorf("a peer of a package in the root: %d (%s), in the root %d", u.Verdict, u.Reason, all[""].Uses["zod"].Verdict)
	}
	// Settings belong to the package that has the tool, not to one above it.
	jest := analyzeAll(t, map[string]string{"package.json": `{"name": "t", "workspaces": ["packages/*"], "dependencies": {"jest": "27", "mocha": "9"}}`, "x.js": "",
		"packages/a/package.json": `{"name": "a", "devDependencies": {"jest": "27"}}`, "packages/a/jest.config.js": "module.exports = {}", "packages/a/.mocharc.json": "{}"})
	if x, y := jest[""].Uses["jest"], jest[""].Uses["mocha"]; x.Verdict == Used || y.Verdict != Used || jest["packages/a"].Uses["jest"].Verdict != Used {
		t.Errorf("settings below: jest %d (%s), mocha %d", x.Verdict, x.Reason, y.Verdict)
	}
	// A list of what gets released is no use.
	r := analyzeAll(t, map[string]string{"package.json": root, ".changeset/config.json": `{"fixed": [["a", "@x/b"]]}`,
		"packages/a/package.json": `{"name": "a", "dependencies": {"@x/b": "workspace:*"}}`, "packages/a/x.js": "", "packages/b/package.json": `{"name": "@x/b"}`})["packages/a"]
	if u := r.Uses["@x/b"]; u.Verdict != ProbablyUnused {
		t.Errorf("own package in the settings of changesets: %d (%s)", u.Verdict, u.Reason)
	}
	// Settings of the project's own that nothing here loads.
	files := map[string]string{"package.json": root,
		"packages/a/package.json": `{"name": "a", "devDependencies": {"@x/eslint": "workspace:*", "@x/ts": "workspace:*"}}`, "packages/a/x.js": "", "packages/a/tsconfig.json": `{"extends": "@x/ts/base.json"}`,
		"packages/e/package.json": `{"name": "@x/eslint"}`, "packages/t/package.json": `{"name": "@x/ts"}`}
	r = analyzeAll(t, files)["packages/a"]
	if r.Uses["@x/eslint"].Verdict != ProbablyUnused || r.Uses["@x/ts"].Verdict != Used {
		t.Errorf("own packages: %d and %d", r.Uses["@x/eslint"].Verdict, r.Uses["@x/ts"].Verdict)
	}
}

// "path" is a package for the browser. Settings and servers get the module
// of Node.js under this name, whatever packs the rest of the app.
func TestModulesOfNode(t *testing.T) {
	for file, want := range map[string]struct {
		text string
		v    Verdict
	}{
		"vite.config.js": {"import path from 'path'", ProbablyUnused},
		"src/a.js":       {"import path from 'path'", Used},
		"api/a.js":       {"import path from 'path'; import fs from 'fs'", ProbablyUnused},
	} {
		r := analyze(t, map[string]string{"package.json": `{"name": "t", "dependencies": {"path": "0.12.7", "vite": "5"}}`, "src/index.js": "", file: want.text})
		if got := r.Uses["path"].Verdict; got != want.v {
			t.Errorf("%s: verdict %d, want %d", file, got, want.v)
		}
	}
}

func analyzeWith(t *testing.T, files map[string]string, opts Options) map[string]*Result {
	t.Helper()
	p, tree, err := project.Load(t.Context(), write(t, files))
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeNPM(t.Context(), p, tree, opts)
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]*Result{}
	for m, r := range res {
		all[m.Dir] = r
	}
	return all
}
