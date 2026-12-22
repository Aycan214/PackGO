package usage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Aycan214/packgo/internal/project"
)

// Part of the project is missing, so nothing is called unused for certain.
func TestGone(t *testing.T) {
	const manifest = `{"dependencies": {"left-pad": "1"}}`
	for name, c := range map[string]struct {
		files map[string]string
		want  Verdict
	}{
		"whole":            {map[string]string{"index.html": `<script type="module" src="/src/a.js"></script>`}, Unused},
		"entry":            {map[string]string{"index.html": `<script type="module" src="/src/index.jsx"></script>`}, Unclear},
		"entry in public":  {map[string]string{"index.html": `<script type="module" src="/x.js"></script>`, "public/x.js": ""}, Unused},
		"runtime settings": {map[string]string{"index.html": `<script src="/env.js"></script>`}, Unused},
		"other site":       {map[string]string{"index.html": `<script type="module" src="https://x.test/a.js"></script>`}, Unused},
		"include":          {map[string]string{"tsconfig.json": `{"include": ["app/**/*", "env.d.ts"], /* x */}`}, Unclear},
		"include, one in":  {map[string]string{"tsconfig.json": `{"include": ["app", "src/**/*.ts"]}`}, Unused},
		"include all":      {map[string]string{"tsconfig.json": `{"include": ["**/*.ts", ".next/types/**/*.ts"]}`}, Unused},
		"archive":          {map[string]string{".gitattributes": "# x\n*.md export-ignore\nlib export-ignore\n"}, Unclear},
		"archive, tests":   {map[string]string{".gitattributes": "/tests/ export-ignore\n"}, Unclear},
		"archive, whole":   {map[string]string{".gitattributes": "src export-ignore\n.github export-ignore\ndocs export-ignore\nMakefile text"}, Unused},
		"submodule":        {map[string]string{".gitmodules": "[submodule \"x\"]\n\tpath = vendor/x\n"}, ProbablyUnused},
		"submodule is in":  {map[string]string{".gitmodules": "[submodule \"x\"]\n\tpath = vendor/x\n", "vendor/x/a.txt": ""}, Unused},
		"sparse":           {map[string]string{".git/config": "[core]\n\tsparseCheckout = true\n"}, Unclear},
		"made by a tool":   {map[string]string{".gitignore": "/src/proto/**/*.ts\n", "src/b.ts": "import {x} from '@/proto/a/x.client'"}, ProbablyUnused},
		"made, relative":   {map[string]string{".gitignore": "*.gen.ts\n", "src/b.ts": "import {x} from './x.gen'"}, ProbablyUnused},
		"made, is in":      {map[string]string{".gitignore": "*.gen.ts\n", "src/b.ts": "import {x} from './x.gen'", "src/x.gen.ts": "let y"}, Unused},
		"result of build":  {map[string]string{".gitignore": "dist\n", "src/b.ts": "import {x} from '../dist/x.js'"}, Unused},
		"broken import":    {map[string]string{".gitignore": "*.gen.ts\n", "src/b.ts": "import {x} from './nothing'"}, Unused},
		"not sparse":       {map[string]string{".git/config": "[core]\n\tsparseCheckout = false\n", ".gitattributes": "lib export-ignore"}, Unused},
	} {
		c.files["package.json"], c.files["src/a.js"] = manifest, "let x"
		r := analyze(t, c.files)
		if got := r.Uses["left-pad"].Verdict; got != c.want {
			t.Errorf("%s: %d, want %d (%+v)", name, got, c.want, r.Gone)
		}
	}
}

// Tests that Git ignores are in the folder all the same, and so is code that a
// tool made. What they import is not surely unused.
func TestHiddenFiles(t *testing.T) {
	r := analyze(t, map[string]string{
		"package.json":              `{"dependencies": {"left-pad": "1", "in-build": "1", "used": "1", "no-one": "1"}, "devDependencies": {"@testing-library/react": "1"}}`,
		".gitignore":                "/src/**/__tests__/\n/build/\n*.gen.ts\n",
		"src/a.js":                  "import 'used'",
		"src/x/__tests__/a.test.js": "import {render} from '@testing-library/react'",
		"src/api.gen.ts":            "import p from 'left-pad'; import u from 'used'",
		"build/a.js":                "require('in-build')",
	})
	for name, want := range map[string]Verdict{"left-pad": Unclear, "@testing-library/react": Unclear, "used": Used, "in-build": Unused, "no-one": Unused} {
		if u := r.Uses[name]; u.Verdict != want {
			t.Errorf("%s: %d, want %d (%s %v)", name, u.Verdict, want, u.Reason, u.Args)
		}
	}
}

func TestLinkOutside(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	write := func(p, text string) {
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "package.json"), `{"dependencies": {"left-pad": "1"}}`)
	write(filepath.Join(dir, "a.js"), "let x")
	write(filepath.Join(other, "b.js"), "import 'left-pad'")
	if err := os.Symlink(other, filepath.Join(dir, "shared")); err != nil {
		t.Skip("no right to make links here:", err)
	}
	p, tree, err := project.Load(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeNPM(t.Context(), p, tree, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Uses["left-pad"].Verdict != Unclear {
			t.Errorf("%+v", r.Uses["left-pad"])
		}
	}
}
