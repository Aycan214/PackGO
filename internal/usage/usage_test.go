package usage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// write puts the files of a project into a folder of its own.
func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func analyzeAll(t *testing.T, files map[string]string) map[string]*Result {
	t.Helper()
	return analyzeWith(t, files, Options{})
}

// analyze returns the result for the root, or for the only package there is.
func analyze(t *testing.T, files map[string]string) *Result {
	t.Helper()
	all := analyzeAll(t, files)
	for dir, r := range all {
		if dir == "" || len(all) == 1 {
			return r
		}
	}
	t.Fatal("no package.json was read")
	return nil
}

// Every case but the first is a use that a simple search for imports misses.
func TestVerdicts(t *testing.T) {
	for _, c := range []struct {
		dep, file, text string
		want            Verdict
	}{
		{"left-pad", "src/a.js", "let x", Unused},
		{"left-pad", "src/a.js", "import p from 'left-pad'", Used},
		{"left-pad", "README.md", "uses left-pad", ProbablyUnused},
		{"left-pad", "src/a.js", "load('left-pad')", Unclear},
		{"eslint-plugin-react", ".eslintrc.json", `{"extends": ["plugin:react/recommended"]}`, Used},
		{"eslint-plugin-react", "tsconfig.json", `{"compilerOptions": {"jsx": "react"}}`, Unused},
		{"@babel/preset-env", "babel.config.js", "module.exports = {presets: ['@babel/env']}", Used},
		{"marked", "demo.html", `<script src="node_modules/marked/marked.js"></script>`, Used},
		{"typescript", "src/a.ts", "let x", Used},
		{"mocha", "test/a.js", "describe('x', () => {})", Unclear},
		{"mocha", "src/a.js", "let x", Unused},
		{"autoprefixer", "postcss.config.js", "module.exports = {plugins: {autoprefixer: {}}}", Used},
		{"autoprefixer", "next.config.js", "module.exports = {x: {autoprefixer: {}}}", Unclear},
		{"globals", "eslint.config.js", "export default [{languageOptions: {globals: {}}}]", Unused},
		{"@expo/ngrok", "README.md", "npm install @expo/ngrok@^4 --save-dev", ProbablyUnused},
		{"rimraf", "Makefile", "clean:\n\tnpx rimraf dist", Used},
		{"moment-x", "src/a.js", "require('moment-' + x)", Used},
	} {
		r := analyze(t, map[string]string{"package.json": `{"name": "t", "dependencies": {"` + c.dep + `": "1"}}`, "src/index.js": "", c.file: c.text})
		if got := r.Uses[c.dep].Verdict; got != c.want {
			t.Errorf("%s with %s: verdict %d, want %d", c.dep, c.file, got, c.want)
		}
	}
}

func TestMissingAndAliases(t *testing.T) {
	r := analyze(t, map[string]string{
		"package.json":        `{"name": "t", "dependencies": {"a": "1"}}`,
		"tsconfig.json":       `{"compilerOptions": {"paths": {"app/*": ["./src/*"]}}}`,
		"src/components/x.ts": "",
		"src/index.ts":        "import 'a'; import 'gone'; import 'app/x'; import 'components/x'; import 'fs'; import 't'; import type {Q} from 'typed'",
		"src/index.test.ts":   "import 'only-tests'",
		"examples/a/index.ts": "import 'only-example'",
	})
	if len(r.Missing) != 2 || r.Missing[0].Name != "components" || r.Missing[0].Unsure == "" || r.Missing[1].Name != "gone" || r.Missing[1].Unsure != "" {
		t.Errorf("missing = %+v", r.Missing)
	}
}

// Vite and Rollup take a list of { find, replacement } with patterns as well.
// A web version of a phone app had 13 packages called missing because of it.
func TestAliasesWrittenAsPatterns(t *testing.T) {
	r := analyze(t, map[string]string{
		"package.json": `{"name": "t", "devDependencies": {"vite": "8"}}`,
		"vite.config.js": `export default { resolve: { alias: [
			{ find: /^react-native$/, replacement: shim('rn.js') },
			{ find: /^@expo\/vector-icons$/, replacement: shim('icons.js') },
			{ find: /^(expo-blur|expo-camera)$/, replacement: shim('expo.js') },
			{ find: 'plain', replacement: './src/plain' },
		] } }`,
		"src/index.js": "import 'react-native'; import '@expo/vector-icons'; import 'expo-blur'; import 'expo-camera'; import 'plain'; import 'expo-location'",
	})
	if len(r.Missing) != 1 || r.Missing[0].Name != "expo-location" {
		t.Errorf("missing = %+v, want only expo-location", r.Missing)
	}
}

// An Express server keeps production code in server.js and config/. Both
// names once counted as settings of a tool, and the packages as test-only.
func TestServerIsNotATool(t *testing.T) {
	for file, want := range map[string]string{"backend/server.js": "code", "app.js": "code", "config/passport.js": "other", "src/integration/pay.ts": "other", "src/a.test.js": "tests", "gulpfile.js": "tests", "next.config.js": "tests"} {
		u := analyze(t, map[string]string{"package.json": `{"name": "t", "dependencies": {"morgan": "1"}}`, file: "import m from 'morgan'"}).Uses["morgan"]
		got := map[string]int{"code": len(u.Code), "other": len(u.Other), "tests": len(u.Tests)}
		if got[want] != 1 || got["code"]+got["other"]+got["tests"] != 1 {
			t.Errorf("%s: %v, want one in %s", file, got, want)
		}
	}
}

// Uses that stand somewhere else in the project than in the package that
// declares it.
func TestLastLook(t *testing.T) {
	for name, c := range map[string]struct {
		file, text string
		want       Verdict
	}{
		"script of another folder":     {"tools/build/x.cs", `File.Copy("../node_modules/leftpad/x.wasm")`, Unclear},
		"CI job":                       {".github/workflows/x.yml", "jobs:\n  a:\n    steps:\n      - run: npx leftpad publish\n", Used},
		"CI job, more in front":        {".github/workflows/x.yml", "jobs:\n  a:\n    steps:\n      - run: cd x && npx leftpad\n", Used},
		"an ordinary word in prose":    {"src/x.go", "// the leftpad of the page", Unused},
		"another package's name":       {"src/x.go", `"leftpadding"`, Unused},
		"part of a path":               {"src/x.go", `"@types/leftpad-x"`, Unused},
		"in quotes in another place":   {"src/x.go", `run("leftpad")`, Unclear},
		"a list of licenses":           {"THIRD-PARTY-NOTICES.json", `{"leftpad": "MIT"}`, Unused},
		"too large for the first look": {"src/big.js", strings.Repeat("// filler\n", 1<<18) + "import x from 'leftpad'", Unclear},
		"larger than anything":         {"src/huge.js", strings.Repeat("// filler\n", 7<<20), Unclear},
		"peer of a member":             {"packages/a/package.json", `{"name": "a", "peerDependencies": {"leftpad": "*"}}`, Unclear},
	} {
		r := analyze(t, map[string]string{"package.json": `{"name": "t", "workspaces": ["packages/*"], "dependencies": {"leftpad": "1"}}`, "src/index.js": "", c.file: c.text})
		if got := r.Uses["leftpad"].Verdict; got != c.want {
			t.Errorf("%s: verdict %d, want %d", name, got, c.want)
		}
	}
}

// Modules that Docusaurus creates are not missing packages.
func TestMadeUpModules(t *testing.T) {
	r := analyze(t, map[string]string{
		"package.json": `{"name": "t", "dependencies": {"@docusaurus/core": "3"}}`,
		"src/a.js":     "import '@theme/Layout'; import '@docusaurus/Link'; import '@site/x.json'; import '@docusaurus/theme-common'",
	})
	if len(r.Missing) != 1 || r.Missing[0].Name != "@docusaurus/theme-common" {
		t.Errorf("missing: %v", r.Missing)
	}
}

// Nobody runs prettier in a script here, but people type "npx prettier .".
func TestCommandsTypedByHand(t *testing.T) {
	r := analyze(t, map[string]string{"package.json": `{"name": "t", "dependencies": {"semver": "1"}, "devDependencies": {"prettier": "1", "left-pad": "1"}}`, "src/index.js": ""})
	for name, want := range map[string]Verdict{"prettier": ProbablyUnused, "left-pad": Unused, "semver": Unused} {
		if got := r.Uses[name].Verdict; got != want {
			t.Errorf("%s: verdict %d, want %d", name, got, want)
		}
	}
}

func TestIdleFiles(t *testing.T) {
	const pkg = `{"name": "t", "private": true, "dependencies": {"chart": "1"}}`
	idle := map[string]string{"src/main.tsx": "import './app'", "src/app.tsx": "import '@/components/ui/button'", "src/components/ui/button.tsx": "", "src/components/ui/graph.tsx": "import 'chart'"}
	for name, c := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"nobody names it":                {nil, true},
		"another idle file names it":     {map[string]string{"src/components/ui/panel.tsx": "import './graph'"}, true},
		"two idle files in a circle":     {map[string]string{"src/components/ui/panel.tsx": "import './graph'", "src/components/ui/graph.tsx": "import 'chart'; import './panel'"}, true},
		"documentation of its own name":  {map[string]string{"README.md": "the graph is nice"}, true},
		"a closing tag and a route":      {map[string]string{"src/app.tsx": "import '@/components/ui/button'; <graph>x</graph>; go('/graph'); fetch('https://x.test/api/graph'); import './graph'"}, true},
		"text of another folder":         {map[string]string{"x.go": `"api/graph"`}, true},
		"its name in its own text":       {map[string]string{"src/components/ui/graph.tsx": "import 'chart'; <div data-slot=\"chart\"/>"}, true},
		"its folder in another language": {map[string]string{"x.go": `"ui/graph"`}, false},
		"added to a folder":              {map[string]string{"src/app.tsx": "load(dir + '/graph')"}, false},
		"added to a computed folder":     {map[string]string{"src/app.tsx": "import(`${dir}/graph`)"}, false},
		"alias of its own":               {map[string]string{"src/app.tsx": "import '@ui/graph'"}, false},
		"alias in the settings":          {map[string]string{"tsconfig.json": `{"compilerOptions": {"paths": {"parts/*": ["./src/components/ui/*"]}}}`, "src/app.tsx": "import 'parts/graph'"}, false},
		"imported from below":            {map[string]string{"src/x/y.ts": "import '../components/ui/graph'"}, false},
		"imported":                       {map[string]string{"src/app.tsx": "import '@/components/ui/graph'"}, false},
		"imported in other letters":      {map[string]string{"src/app.tsx": "import '@/components/ui/Graph'"}, false},
		"imported by a used file":        {map[string]string{"src/components/ui/button.tsx": "import './graph.js'"}, false},
		"imported in documentation":      {map[string]string{"docs/a.md": "import G from '@site/src/components/ui/graph'"}, false},
		"through baseUrl":                {map[string]string{"src/app.tsx": "import 'graph'"}, false},
		"computed":                       {map[string]string{"src/app.tsx": "import(`./components/ui/${x}.tsx`)"}, false},
		"pattern":                        {map[string]string{"src/app.tsx": "import.meta.glob('./components/**/*.tsx')"}, false},
		"pattern with an alias":          {map[string]string{"src/app.tsx": "import.meta.glob('@/components/ui/*.tsx')"}, false},
		"a whole folder":                 {map[string]string{"src/app.tsx": "require.context('./components', true, /tsx$/)"}, false},
		"a folder that is read":          {map[string]string{"src/app.ts": "import fs from 'node:fs'; fs.readdirSync(path.join(root, 'components'))"}, false},
		"another file uses the package":  {map[string]string{"src/x.ts": "import 'chart'"}, false},
		"a page":                         {map[string]string{"src/components/ui/graph.tsx": "", "src/pages/ui/graph.tsx": "import 'chart'"}, false},
		"loaded by the framework":        {map[string]string{"package.json": `{"name": "t", "private": true, "dependencies": {"chart": "1", "nuxt": "3"}}`}, false},
		"through a package of its name":  {map[string]string{"src/components/ui/graph.tsx": "", "src/components/ui/chart.tsx": "import 'chart'"}, true},
		"next to a page of Next.js":      {map[string]string{"package.json": `{"name": "t", "private": true, "dependencies": {"chart": "1", "next": "16"}}`, "src/components/ui/graph.tsx": "", "app/x/graph.tsx": "import 'chart'"}, true},
		"a page of Next.js":              {map[string]string{"package.json": `{"name": "t", "private": true, "dependencies": {"chart": "1", "next": "16"}}`, "src/components/ui/graph.tsx": "", "app/x/page.tsx": "import 'chart'"}, false},
		"code made by a tool":            {map[string]string{".gitignore": "made/", "src/app.tsx": "import '@/components/ui/button'; import '../made/x'"}, true},
		"computed, with a bundler":       {map[string]string{"package.json": `{"name": "t", "private": true, "dependencies": {"chart": "1", "vite": "5"}}`, "src/app.tsx": "import(x)"}, true},
		"computed, without one":          {map[string]string{"src/app.tsx": "import(x)"}, false},
		"an address and a comment":       {map[string]string{"src/app.tsx": "//graph\nlet x = 'https://graph.test/docs'"}, true},
		"a list of files in the docs":    {map[string]string{"README.md": "- src/components/ui/graph.tsx draws"}, true},
		"index of a folder":              {map[string]string{"src/components/ui/index.ts": "export * from './graph'"}, true},
		"index of a folder, imported":    {map[string]string{"src/components/ui/index.ts": "export * from './graph'", "src/app.tsx": "import '@/components/ui'"}, false},
		"code in another folder":         {map[string]string{"src/components/ui/graph.tsx": "", "src/domain/graph.ts": "import 'chart'; export const x = 1"}, true},
		"the same, named in quotes":      {map[string]string{"src/components/ui/graph.tsx": "", "src/domain/graph.ts": "import 'chart'; export const x = 1", "x.json": `["graph"]`}, false},
		"the same, named in the docs":    {map[string]string{"src/components/ui/graph.tsx": "", "src/domain/graph.ts": "import 'chart'; export const x = 1", "README.md": "see domain/graph.ts"}, false},
		"a script in another folder":     {map[string]string{"src/components/ui/graph.tsx": "", "src/domain/graph.ts": "import 'chart'"}, false},
		"functions that a service finds": {map[string]string{"src/components/ui/graph.tsx": "", "convex/graph.ts": "import 'chart'; export const x = 1"}, false},
		"a library with a closed list":   {map[string]string{"package.json": `{"name": "t", "exports": {".": "./src/main.tsx"}, "version": "1.0.0", "dependencies": {"chart": "1"}}`}, true},
		"a library with a pattern":       {map[string]string{"package.json": `{"name": "t", "exports": {"./*": "./src/*.tsx"}, "version": "1.0.0", "dependencies": {"chart": "1"}}`}, false},
		"a class of Tailwind":            {map[string]string{"src/app.tsx": "let c = 'group-data-[viewport=false]/graph:bg-x'"}, true},
		"a slash next to file functions": {map[string]string{"src/x.ts": "import fs from 'fs'; p.split('/')"}, true},
		"a file below is read":           {map[string]string{"src/x/y.ts": "import fs from 'fs'; fs.readFileSync(new URL(`../${name}`, import.meta.url))"}, true},
		"the folder above is read":       {map[string]string{"src/x/y.ts": "import fs from 'fs'; fs.readdirSync('..')"}, false},
		"a comment in a string":          {map[string]string{"src/x.ts": "let c = '/* made by a tool */'; let d = '/*'"}, true},
		"a folder in a folder is read":   {map[string]string{"src/x.ts": "import fs from 'fs'\nlet a = 'b'\nfs.readdirSync(path.join(root, 'src', 'proto'))"}, true},
		"two folders are read":           {map[string]string{"src/x.ts": "import fs from 'fs'; for (const d of ['proto', 'components']) fs.readdirSync(d)"}, false},
		"sample in the documentation":    {map[string]string{"README.md": "```js\nimport G from './components/ui/graph'\n```\n"}, true},
		"the word index":                 {map[string]string{"src/components/ui/graph.tsx": "", "src/router/index.ts": "import 'chart'; export const r = 1", "src/app.tsx": "x('index')"}, true},
		"a view that an idle file names": {map[string]string{"src/components/ui/graph.tsx": "", "src/router/index.ts": "export const r = 1; import '../views/Load.vue'", "src/views/Load.vue": "<script>import 'chart'</script>"}, true},
		"a published library":            {map[string]string{"package.json": `{"name": "t", "main": "src/main.tsx", "version": "1.0.0", "dependencies": {"chart": "1"}}`}, false},
	} {
		files := map[string]string{"package.json": pkg}
		for _, m := range []map[string]string{idle, c.files} {
			for k, v := range m {
				files[k] = v
			}
		}
		u := analyze(t, files).Uses["chart"]
		if got := len(u.Idle) > 0; got != c.want || u.Verdict != Used {
			t.Errorf("%s: idle %v, verdict %d", name, u.Idle, u.Verdict)
		}
	}
}

// A package that only an unused package needs is not used either.
func TestLeaningOnUnused(t *testing.T) {
	const deps = `"dependencies": {"kit": "1", "form": "1", "styled": "1", "base": "1", "deep": "1", "valid": "1", "maybe": "1", "sass": "1", "@types/kit": "1", "@types/form": "1"}`
	lock := `{"lockfileVersion": 3, "packages": {"": {"name": "t", ` + deps + `},
		"node_modules/kit": {"version": "1.0.0", "peerDependencies": {"styled": "*", "deep": "*"}},
		"node_modules/form": {"version": "1.0.0", "peerDependencies": {"valid": "*", "maybe": "*", "sass": "*"}, "peerDependenciesMeta": {"maybe": {"optional": true}, "sass": {"optional": true}}},
		"node_modules/styled": {"version": "1.0.0", "peerDependencies": {"base": "*"}}, "node_modules/base": {"version": "1.0.0"}, "node_modules/deep": {"version": "1.0.0"},
		"node_modules/valid": {"version": "1.0.0"}, "node_modules/maybe": {"version": "1.0.0"}, "node_modules/sass": {"version": "1.0.0"}, "node_modules/@types/kit": {"version": "1.0.0"}, "node_modules/@types/form": {"version": "1.0.0"}}}`
	files := map[string]string{
		"package.json":      `{"name": "t", ` + deps + `}`,
		"package-lock.json": lock,
		"src/a.js":          "import 'form'; import 'deep'",
	}
	check := func(want map[string]Verdict) {
		t.Helper()
		r := analyze(t, files)
		for name, v := range want {
			if u := r.Uses[name]; u.Verdict != v {
				t.Errorf("%s: verdict %d (%s), want %d", name, u.Verdict, u.Reason, v)
			}
		}
	}
	check(map[string]Verdict{"kit": Unused, "styled": ProbablyUnused, "base": ProbablyUnused, "@types/kit": ProbablyUnused, "deep": Used, "form": Used, "valid": Used, "@types/form": Used, "maybe": ProbablyUnused, "sass": ProbablyUnused})
	files["src/b.vue"] = `<style lang="scss">a {}</style>`
	check(map[string]Verdict{"sass": Unclear})
	delete(files, "src/b.vue")
	files["src/a.js"] += "; import 'kit/dist/kit.scss'"
	check(map[string]Verdict{"sass": Unclear, "kit": Used, "styled": Used, "base": Used, "@types/kit": Used})
}

func TestNamesOfNode(t *testing.T) {
	const code = "import url from 'url'; import 'util/'"
	for name, c := range map[string]struct {
		extra string
		want  map[string]Verdict
	}{
		"plain":     {`"private": true`, map[string]Verdict{"fs": ProbablyUnused, "url": ProbablyUnused, "util": Used}},
		"bundled":   {`"private": true, "devDependencies": {"vite": "7"}`, map[string]Verdict{"fs": ProbablyUnused, "url": Used, "util": Used}},
		"published": {`"version": "1.0.0", "main": "src/a.js"`, map[string]Verdict{"fs": ProbablyUnused, "url": Used, "util": Used}},
	} {
		r := analyze(t, map[string]string{"package.json": `{"name": "t", ` + c.extra + `, "dependencies": {"fs": "0", "url": "0", "util": "0"}}`, "src/a.js": code, "src/b.js": "import fs from 'fs'"})
		for p, want := range c.want {
			if u := r.Uses[p]; u.Verdict != want {
				t.Errorf("%s: %s: verdict %d (%s), want %d", name, p, u.Verdict, u.Reason, want)
			}
		}
	}
}

// The root lists what only a package below uses.
func TestAnotherPartUsesIt(t *testing.T) {
	for name, c := range map[string]struct {
		root, below string // more dependencies of the two
		file, text  string
		want        Verdict
	}{
		"declares it itself":          {``, `"left-pad": "1"`, "", "", ProbablyUnused},
		"does not":                    {``, ``, "", "", Used},
		"an app that has it apart":    {`, "next": "16"`, `"left-pad": "1"`, "", "", ProbablyUnused},
		"an app that packs it":        {`, "next": "16", "a": "workspace:*"`, `"left-pad": "1"`, "", "", ProbablyUnused},
		"an app that leaves some out": {`, "next": "16", "a": "workspace:*"`, `"left-pad": "1"`, "next.config.js", "module.exports = {serverExternalPackages: list}", Unclear},
		"an app that imports files":   {`, "electron": "16"`, `"left-pad": "1"`, "x.js", "import './packages/a/x'", Unclear},
		"an app with an alias":        {`, "electron": "16"`, `"left-pad": "1"`, "tsconfig.json", `{"compilerOptions": {"paths": {"a/*": ["../x/*"]}}}`, Unclear},
	} {
		files := map[string]string{
			"package.json":            `{"name": "t", "private": true, "workspaces": ["packages/*"], "dependencies": {"left-pad": "1"` + c.root + `}}`,
			"packages/a/package.json": `{"name": "a", "private": true, "dependencies": {` + c.below + `}}`,
			"packages/a/x.js":         "import 'left-pad'",
		}
		if c.file != "" {
			files[c.file] = c.text
		}
		if u := analyze(t, files).Uses["left-pad"]; u.Verdict != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, u.Verdict, u.Reason, c.want)
		}
	}
}

func TestWordsInSettings(t *testing.T) {
	for name, c := range map[string]struct {
		dep, file, text string
		want            Verdict
	}{
		"plugin of another tool": {"@bufbuild/protoc-gen-es", "buf.gen.yaml", "plugins:\n  - local: protoc-gen-es\n", Used},
		"service":                {"redis", "docker-compose.yml", "services:\n  redis:\n    image: redis\n", ProbablyUnused},
		"comment in JSON":        {"history", "tsconfig.json", "{// for the history\n}", Unused},
		"comment in a script":    {"global", "Dockerfile", "FROM node\n# RUN npm i -g global\n", Unused},
		"asked by a warning":     {"baseline-browser-mapping", "x.txt", "", Unclear},
		"setting of shadcn":      {"tsx", "components.json", `{"tsx": true}`, ProbablyUnused},
	} {
		u := analyze(t, map[string]string{"package.json": `{"name": "t", "devDependencies": {"` + c.dep + `": "1"}}`, "a.js": "", c.file: c.text}).Uses[c.dep]
		if u.Verdict != c.want {
			t.Errorf("%s: verdict %d (%s), want %d", name, u.Verdict, u.Reason, c.want)
		}
	}
}

// @babel/helper wants @babel/core from whoever installs it, which is
// @babel/core itself.
func TestResolversOfESLint(t *testing.T) {
	for file, text := range map[string]string{
		".eslintrc.js":      "module.exports = {settings: {'import/resolver': {node: {}, webpack: {config: './w.js'}, typescript: {}}}}",
		".eslintrc.json":    `{"settings": {"import/resolver": {"webpack": {"config": "./w.js"}, "typescript": {}}}}`,
		"eslint.config.mjs": "export default [{settings: {'import/resolver': {typescript: true, webpack: true}}}]",
	} {
		r := analyze(t, map[string]string{
			"package.json": `{"devDependencies": {"eslint-import-resolver-typescript": "1", "eslint-import-resolver-webpack": "1", "eslint-import-resolver-alias": "1"}}`,
			file:           text, "src/a.js": "let x",
		})
		for name, want := range map[string]Verdict{"typescript": Used, "webpack": Used, "alias": Unused} {
			if u := r.Uses["eslint-import-resolver-"+name]; u.Verdict != want {
				t.Errorf("%s, %s: %d, want %d (%s)", file, name, u.Verdict, want, u.Reason)
			}
		}
	}
}

func TestPeerOfItsOwnParts(t *testing.T) {
	const deps = `"dependencies": {"core": "1", "tool": "1", "base": "1"}`
	r := analyze(t, map[string]string{
		"package.json": `{"name": "t", ` + deps + `}`,
		"package-lock.json": `{"lockfileVersion": 3, "packages": {"": {"name": "t", ` + deps + `},
			"node_modules/core": {"version": "1.0.0", "dependencies": {"helper": "1"}}, "node_modules/helper": {"version": "1.0.0", "peerDependencies": {"core": "*"}},
			"node_modules/tool": {"version": "1.0.0", "dependencies": {"part": "1"}}, "node_modules/part": {"version": "1.0.0", "peerDependencies": {"base": "*"}}, "node_modules/base": {"version": "1.0.0"}}}`,
		"a.js": "import 'tool'",
	})
	for name, want := range map[string]Verdict{"core": Unused, "tool": Used, "base": Used} {
		if u := r.Uses[name]; u.Verdict != want {
			t.Errorf("%s: verdict %d (%s %s), want %d", name, u.Verdict, u.Reason, u.on, want)
		}
	}
}

func TestNeededByTheTool(t *testing.T) {
	r := analyze(t, map[string]string{
		"package.json":      `{"name": "t", "private": true, "scripts": {"dev": "react-router dev"}, "dependencies": {"@react-router/node": "7", "isbot": "5", "nodemon": "3", "left-pad": "1", "@types/graph": "1"}, "devDependencies": {"@react-router/dev": "7", "webpack": "5", "ts-node": "1"}}`,
		"webpack.config.ts": "export default {}",
	})
	for name, want := range map[string]Verdict{"@react-router/node": Used, "isbot": Used, "ts-node": Used, "nodemon": ProbablyUnused, "left-pad": Unused} {
		if u := r.Uses[name]; u.Verdict != want {
			t.Errorf("%s: verdict %d (%s), want %d", name, u.Verdict, u.Reason, want)
		}
	}
}

// The settings of ESLint name packages that only another one brings along.
func TestBringsAlongWhatIsUsed(t *testing.T) {
	lock := `{"lockfileVersion": 3, "packages": {"": {"name": "t", "dependencies": {"typescript-eslint": "8", "left-pad": "1", "tool": "1", "helper": "1"}},
		"node_modules/typescript-eslint": {"version": "8.0.0", "dependencies": {"@typescript-eslint/parser": "8", "@typescript-eslint/eslint-plugin": "8"}},
		"node_modules/@typescript-eslint/parser": {"version": "8.0.0"},
		"node_modules/@typescript-eslint/eslint-plugin": {"version": "8.0.0"},
		"node_modules/tool": {"version": "1.0.0", "dependencies": {"deep": "1"}},
		"node_modules/deep": {"version": "1.0.0", "bin": {"deepen": "x.js"}},
		"node_modules/helper": {"version": "1.0.0"},
		"node_modules/left-pad": {"version": "1.0.0"}}}`
	for name, c := range map[string]struct {
		file, text string
		script     string
		pkg        string
		want       Verdict
	}{
		"parser":            {".eslintrc", `{"parser": "@typescript-eslint/parser"}`, "", "typescript-eslint", Unclear},
		"plugin in short":   {".eslintrc", `{"extends": ["plugin:@typescript-eslint/recommended"]}`, "", "typescript-eslint", Unclear},
		"import":            {"a.js", "import 'deep'", "", "tool", Unclear},
		"command":           {"a.js", "", "deepen --all", "tool", Unclear},
		"nothing uses that": {"a.js", "", "", "tool", Unused},
		"another package":   {"a.js", "import 'deep'", "", "left-pad", Unused},
	} {
		r := analyze(t, map[string]string{
			"package.json":      `{"name": "t", "private": true, "scripts": {"x": "` + c.script + `"}, "dependencies": {"typescript-eslint": "8", "left-pad": "1", "tool": "1", "helper": "1"}}`,
			"package-lock.json": lock,
			"b.js":              "",
			c.file:              c.text,
		})
		if u := r.Uses[c.pkg]; u.Verdict != c.want {
			t.Errorf("%s: verdict %d (%s %v), want %d", name, u.Verdict, u.Reason, u.Args, c.want)
		}
	}
}

// Tests write files into a template, and those files need its packages.
func TestTestsWriteIntoATemplate(t *testing.T) {
	u := analyzeAll(t, map[string]string{
		"package.json":            `{"name": "tests", "private": true, "workspaces": ["template"], "devDependencies": {"left-pad": "1"}}`,
		"some-test.ts":            "write('a.js', `import 'left-pad'; `)",
		"template/package.json":   `{"name": "template", "private": true, "dependencies": {"left-pad": "1"}}`,
		"template/vite.config.js": "",
	})["template"].Uses["left-pad"]
	if u.Verdict != Unclear {
		t.Errorf("verdict %d (%s), want %d", u.Verdict, u.Reason, Unclear)
	}
}

// date-fns is only there for a calendar that nobody shows.
func TestIdlePassesOn(t *testing.T) {
	files := map[string]string{
		"package.json": `{"name": "t", "private": true, "dependencies": {"calendar": "1", "dates": "1"}}`,
		"package-lock.json": `{"lockfileVersion": 3, "packages": {"": {"name": "t", "dependencies": {"calendar": "1", "dates": "1"}},
			"node_modules/calendar": {"version": "1.0.0", "peerDependencies": {"dates": "1"}}, "node_modules/dates": {"version": "1.0.0"}}}`,
		"src/main.ts":            "",
		"src/components/day.tsx": "import 'calendar'",
	}
	if u := analyze(t, files).Uses["dates"]; len(u.Idle) != 1 {
		t.Errorf("not idle: verdict %d (%s)", u.Verdict, u.Reason)
	}
	files["src/main.ts"] = "import './components/day'"
	if u := analyze(t, files).Uses["dates"]; len(u.Idle) != 0 || u.Verdict != Used {
		t.Errorf("idle: verdict %d (%s)", u.Verdict, u.Reason)
	}
}

// "@/components/ui/graph" of one app is not the file of another one.
func TestSameNameInAnotherPart(t *testing.T) {
	r := analyzeAll(t, map[string]string{
		"package.json":   `{"name": "t", "private": true, "workspaces": ["*"]}`,
		"a/package.json": `{"name": "a", "private": true, "dependencies": {"chart": "1"}}`, "a/src/components/ui/graph.tsx": "import 'chart'", "a/src/main.tsx": "",
		"b/package.json": `{"name": "b", "private": true, "dependencies": {"chart": "1"}}`, "b/src/components/ui/graph.tsx": "import 'chart'", "b/src/main.tsx": "import '@/components/ui/graph'",
		"c/package.json": `{"name": "c", "private": true, "dependencies": {"chart": "1"}}`, "c/src/components/ui/graph.tsx": "import 'chart'", "c/src/main.tsx": "",
		"d/package.json": `{"name": "d", "private": true}`, "d/src/main.tsx": "import '../../c/src/components/ui/graph'",
		"e/package.json": `{"name": "e", "private": true}`, "e/src/main.tsx": "import '@/components/ui/graph'; import '@f/components/ui/graph'",
		"e/tsconfig.json": `{"compilerOptions": {"paths": {"@/*": ["./src/*"], "@f/*": ["../f/src/*"]}}}`,
		"f/package.json":  `{"name": "f", "private": true, "dependencies": {"chart": "1"}}`, "f/src/components/ui/graph.tsx": "import 'chart'", "f/src/main.tsx": "",
	})
	r2 := analyzeAll(t, map[string]string{
		"package.json":            `{"name": "t", "private": true, "workspaces": ["examples/*"]}`,
		"examples/a/package.json": `{"name": "a", "private": true, "dependencies": {"chart": "1"}}`, "examples/a/src/components/ui/graph.tsx": "import 'chart'; export const x = 1", "examples/a/src/main.tsx": "",
		"examples/b/package.json": `{"name": "b", "private": true}`, "examples/b/src/main.tsx": "let slot = 'graph'",
	})
	r["examples/a"] = r2["examples/a"]
	for dir, want := range map[string]bool{"a": true, "b": false, "c": false, "f": false, "examples/a": true} {
		if u := r[dir].Uses["chart"]; len(u.Idle) > 0 != want {
			t.Errorf("%s: idle %v", dir, u.Idle)
		}
	}
}
