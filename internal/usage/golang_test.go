package usage

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/project"
)

func analyzeGo(t *testing.T, files map[string]string) *GoResult {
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
	res, err := AnalyzeGo(t.Context(), p, tree)
	if err != nil {
		t.Fatal(err)
	}
	for m, r := range res {
		if m.Dir == "" {
			return r
		}
	}
	t.Fatal("no result")
	return nil
}

func TestGoUsage(t *testing.T) {
	r := analyzeGo(t, map[string]string{
		"go.mod": `module example.com/app

go 1.26

require (
	example.com/used v1.0.0
	example.com/used/deeper v1.0.0
	example.com/unused v1.0.0
	example.com/windows v1.0.0
	example.com/ignored v1.0.0
	example.com/tests v1.0.0
	example.com/gen v1.0.0
	example.com/nested v1.0.0
	example.com/data v1.0.0
	example.com/marked v1.0.0 // indirect
)

tool example.com/gen/cmd/gen
`,
		"main.go":         "package main\n\nimport (\n\t\"fmt\"\n\t\"example.com/used/pkg\"\n\t\"example.com/app/internal/x\"\n\t\"example.com/gone\"\n)\n",
		"deep.go":         "package main\n\nimport _ \"example.com/used/deeper/a/b\"\n",
		"sys.go":          "//go:build windows && !cgo\n\npackage main\n\nimport _ \"example.com/windows\"\n",
		"tool.go":         "//go:build ignore\n\npackage main\n\nimport _ \"example.com/ignored\"\n",
		"main_test.go":    "package main\n\nimport _ \"example.com/tests\"\nimport _ \"example.com/marked\"\n",
		"sub/go.mod":      "module example.com/sub\n",
		"sub/a.go":        "package sub\n\nimport _ \"example.com/nested\"\n",
		"testdata/a.go":   "package a\n\nimport _ \"example.com/data\"\n",
		"internal/x/x.go": "package x\n",
	})
	want := map[string]Verdict{"example.com/used": Used, "example.com/used/deeper": Used, "example.com/unused": Unused, "example.com/windows": Used, "example.com/ignored": Unused, "example.com/tests": Used, "example.com/gen": Used, "example.com/nested": Unused, "example.com/data": Unused, "example.com/marked": Used}
	for name, v := range want {
		if got := r.Uses[name].Verdict; got != v {
			t.Errorf("%s: %d, want %d", name, got, v)
		}
	}
	if len(r.Missing) != 1 || r.Missing[0].Name != "example.com/gone" || r.Missing[0].Places[0].Line != 7 {
		t.Errorf("missing %+v", r.Missing)
	}
	if len(r.Imports["fmt"]) != 1 {
		t.Error("the standard library is missing from the imports")
	}
}

// TestGoAgreesWithTidy compares with `go mod tidy -diff` on real modules when
// PACKGO_REAL_GO names a folder of clones.
func TestGoAgreesWithTidy(t *testing.T) {
	root := os.Getenv("PACKGO_REAL_GO")
	if root == "" {
		t.Skip("PACKGO_REAL_GO is not set")
	}
	dirs, _ := os.ReadDir(root)
	for _, d := range dirs {
		dir := filepath.Join(root, d.Name())
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
			continue
		}
		t.Run(d.Name(), func(t *testing.T) {
			p, tree, err := project.Load(t.Context(), dir)
			if err != nil {
				t.Fatal(err)
			}
			res, err := AnalyzeGo(t.Context(), p, tree)
			if err != nil {
				t.Fatal(err)
			}
			for m, r := range res {
				if m.Dir != "" {
					continue
				}
				// Tidy's own answer: requirements it wants to add, drop or
				// mark. A module that is tidy has none.
				cmd := exec.Command("go", "mod", "tidy", "-diff")
				cmd.Dir = dir
				out, err := cmd.Output()
				if err != nil && len(out) == 0 {
					t.Skipf("go mod tidy: %v", err)
				}
				var direct []string
				for line := range strings.Lines(string(out)) {
					// "-	path v1" in a block, or "-require path v1".
					f := strings.Fields(strings.Replace(line, "-require", "-", 1))
					if strings.HasPrefix(line, "-") && len(f) == 3 && f[0] == "-" && !strings.Contains(line, "h1:") {
						direct = append(direct, f[1])
					}
				}
				for name, u := range r.Uses {
					if u.Dep.Group != inventory.Prod {
						if len(u.Code)+len(u.Tests) > 0 {
							t.Logf("%s is marked indirect but imported at %v", name, append(u.Code, u.Tests...)[0])
						}
						continue
					}
					if (u.Verdict == Unused) != slices.Contains(direct, name) {
						t.Errorf("%s: verdict %d, tidy changes %v", name, u.Verdict, slices.Contains(direct, name))
					}
				}
				t.Logf("%d requirements, %d files, missing %v, tidy changes %v", len(r.Uses), len(r.Files), r.Missing, direct)
			}
		})
	}
}
