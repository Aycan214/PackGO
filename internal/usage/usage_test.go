package usage

import (
	"os"
	"path/filepath"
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
