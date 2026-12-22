package usage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/project"
)

func analyze(t *testing.T, files map[string]string) *Result {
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
	p, tree, err := project.Load(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeNPM(t.Context(), p, tree, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for m, r := range res {
		if m.Dir == "" || len(res) == 1 {
			return r
		}
	}
	t.Fatal("no result")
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
		{"eslint-plugin-react", "tsconfig.json", `{"compilerOptions": {"jsx": "react"}}`, Unclear},
		{"@babel/preset-env", "babel.config.js", "module.exports = {presets: ['@babel/env']}", Used},
		{"marked", "demo.html", `<script src="node_modules/marked/marked.js"></script>`, Used},
		{"typescript", "src/a.ts", "let x", Used},
		{"mocha", "test/a.js", "describe('x', () => {})", Unclear},
		{"mocha", "src/a.js", "let x", Unused},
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
