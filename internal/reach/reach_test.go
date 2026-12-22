package reach

import (
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/project"
	"github.com/Aycan214/packgo/internal/testnet"
	"github.com/Aycan214/packgo/internal/usage"
)

// graph builds a module that uses example.com/mid and example.com/weak from
// a module cache of its own.
func graph(t *testing.T, cache, app map[string]string) *Graph {
	t.Helper()
	if Root() == "" {
		t.Skip("no Go installation")
	}
	t.Setenv("GOMODCACHE", testnet.Write(t, t.TempDir(), cache))
	files := map[string]string{"go.mod": "module example.com/app\n\ngo 1.26\n\nrequire (\n\texample.com/weak v1.0.0\n\texample.com/mid v1.0.0\n)\n"}
	for k, v := range app {
		files[k] = v
	}
	p, tree, err := project.Load(t.Context(), testnet.Write(t, t.TempDir(), files))
	if err != nil {
		t.Fatal(err)
	}
	res, err := usage.AnalyzeGo(t.Context(), p, tree)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Build(t.Context(), p.Root, p.Manifests[0], res[p.Manifests[0]])
	if err != nil {
		t.Fatal(err)
	}
	return g
}

var cache = map[string]string{
	"example.com/weak@v1.0.0/weak.go":       "package weak\n\nfunc Bad() {}\nfunc Fine() {}\n\ntype T struct{}\n\nfunc (T) Explode() {}\n",
	"example.com/weak@v1.0.0/sub/sub.go":    "package sub\n\nfunc Bad() {}\n",
	"example.com/mid@v1.0.0/mid.go":         "package mid\n\nimport \"example.com/weak\"\n\nfunc Run() { weak.Bad() }\n",
	"example.com/mid@v1.0.0/calm/calm.go":   "package calm\n\nimport \"example.com/weak\"\n\nfunc Run() { weak.Fine() }\n",
	"example.com/mid@v1.0.0/calm/a_test.go": "package calm\n\nimport \"example.com/weak\"\n\nfunc init() { weak.Bad() }\n",
}

func TestAsk(t *testing.T) {
	bad := advisory.GoImport{Path: "example.com/weak", Symbols: []string{"Bad"}}
	for name, c := range map[string]struct {
		code   string
		ask    advisory.GoImport
		level  Level
		symbol string
		sure   bool
	}{
		"called":                     {"import \"example.com/weak\"\n\nfunc main() { weak.Bad() }", bad, Called, "Bad", true},
		"called under another name":  {"import w \"example.com/weak\"\n\nfunc main() { w.Bad() }", bad, Called, "Bad", true},
		"imported, not named":        {"import \"example.com/weak\"\n\nfunc main() { weak.Fine() }", bad, NotNamed, "", false},
		"a local thing has the name": {"import \"example.com/weak\"\n\nfunc main() { weak.Fine(); Bad() }\nfunc Bad() {}", bad, NotNamed, "", false},
		"through another package":    {"import \"example.com/mid\"\n\nfunc main() { mid.Run() }", bad, Referenced, "Bad", false},
		"that one doesn't use it":    {"import \"example.com/mid/calm\"\n\nfunc main() { calm.Run() }", bad, NotNamed, "", false},
		"another package of it":      {"import \"example.com/weak/sub\"\n\nfunc main() { sub.Bad() }", bad, NotImported, "", false},
		"not used at all":            {"func main() {}", bad, NotImported, "", false},
		"a method":                   {"import \"example.com/weak\"\n\nfunc main() { weak.T{}.Explode() }", advisory.GoImport{Path: "example.com/weak", Symbols: []string{"T.Explode"}}, Called, "T.Explode", false},
		"no function named":          {"import \"example.com/weak\"\n\nfunc main() { weak.Fine() }", advisory.GoImport{Path: "example.com/weak"}, Called, "", true},
	} {
		a := graph(t, cache, map[string]string{"main.go": "package main\n\n" + c.code + "\n"}).Ask("example.com/weak", []advisory.GoImport{c.ask})
		if a.Level != c.level || a.Sure != c.sure || c.symbol != "" && !strings.HasSuffix(c.symbol, a.Symbol) || a.TestsOnly {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestOnlyTests(t *testing.T) {
	g := graph(t, cache, map[string]string{"main.go": "package main\n\nfunc main() {}\n", "main_test.go": "package main\n\nimport \"example.com/weak\"\n\nfunc init() { weak.Bad() }\n"})
	if a := g.Ask("example.com/weak", []advisory.GoImport{{Path: "example.com/weak", Symbols: []string{"Bad"}}}); a.Level != Called || !a.TestsOnly {
		t.Errorf("%+v", a)
	}
}

// Without the source code of a module nobody can say that it doesn't get
// there.
func TestMissingSourceIsNotSafe(t *testing.T) {
	some := map[string]string{"example.com/weak@v1.0.0/weak.go": cache["example.com/weak@v1.0.0/weak.go"]}
	g := graph(t, some, map[string]string{"main.go": "package main\n\nimport \"example.com/mid\"\n\nfunc main() { mid.Run() }\n"})
	a := g.Ask("example.com/weak", []advisory.GoImport{{Path: "example.com/weak", Symbols: []string{"Bad"}}})
	if a.Level != Unknown || len(g.Missing()) != 1 || g.Missing()[0] != "example.com/mid" {
		t.Errorf("%+v, missing %q", a, g.Missing())
	}
}

// The go command doesn't download what only other systems need. The go.mod of
// such a module tells whether it can have to do with the vulnerable one.
func TestMissingSourceThatDoesNotMatter(t *testing.T) {
	app := map[string]string{"main.go": "package main\n\nimport \"example.com/mid\"\n\nfunc main() { mid.Run() }\n"}
	for name, c := range map[string]struct {
		mod  string
		more map[string]string
		want Level
	}{
		"needs nothing":              {"module example.com/mid\n\ngo 1.20\n", nil, NotImported},
		"needs it":                   {"module example.com/mid\n\ngo 1.20\n\nrequire example.com/weak v0.9.0 // indirect\n", nil, Unknown},
		"old and names others":       {"module example.com/mid\n\nrequire example.com/deep v1.0.0\n", nil, Unknown},
		"old and the others need it": {"module example.com/mid\n\nrequire example.com/deep v1.0.0\n", map[string]string{"cache/download/example.com/deep/@v/v1.0.0.mod": "module example.com/deep\n\ngo 1.20\n\nrequire example.com/weak v1.0.0\n"}, Unknown},
		"old and the others don't":   {"module example.com/mid\n\nrequire example.com/deep v1.0.0\n", map[string]string{"cache/download/example.com/deep/@v/v1.0.0.mod": "module example.com/deep\n\ngo 1.20\n"}, NotImported},
	} {
		files := map[string]string{"example.com/weak@v1.0.0/weak.go": cache["example.com/weak@v1.0.0/weak.go"], "cache/download/example.com/mid/@v/v1.0.0.mod": c.mod}
		for k, v := range c.more {
			files[k] = v
		}
		g := graph(t, files, app)
		for range 2 {
			if a := g.Ask("example.com/weak", []advisory.GoImport{{Path: "example.com/weak", Symbols: []string{"Bad"}}}); a.Level != c.want || (len(g.Missing()) > 0) != (c.want == Unknown) {
				t.Errorf("%s: %+v, missing %q", name, a, g.Missing())
			}
		}
	}
}

// When not even the go.mod is on this computer, the caller may fetch it.
func TestFetchedGoMod(t *testing.T) {
	g := graph(t, map[string]string{"example.com/weak@v1.0.0/weak.go": cache["example.com/weak@v1.0.0/weak.go"]}, map[string]string{"main.go": "package main\n\nimport \"example.com/mid\"\n\nfunc main() { mid.Run() }\n"})
	want := g.Wanted()
	if len(want) != 1 || want[0].Path != "example.com/mid" || want[0].Version != "v1.0.0" {
		t.Fatalf("wanted: %v", want)
	}
	g.Fetched[want[0]] = []byte("module example.com/mid\n\ngo 1.20\n")
	if a := g.Ask("example.com/weak", []advisory.GoImport{{Path: "example.com/weak", Symbols: []string{"Bad"}}}); a.Level != NotImported || len(g.Wanted()) != 0 {
		t.Errorf("%+v", a)
	}
}

// Generators and lists of tools are part of no build.
func TestFilesOfNoBuild(t *testing.T) {
	files := map[string]string{"example.com/mid@v1.0.0/mid.go": "package mid\n\nfunc Run() {}\n"}
	for name, line := range map[string]string{"a": "//go:build tools", "b": "// +build ignore", "c": "// +build none", "d": "//go:build ignore && linux"} {
		files["example.com/mid@v1.0.0/"+name+".go"] = line + "\n\npackage mid\n\nimport _ \"example.com/gone/" + name + "\"\n"
	}
	g := graph(t, files, map[string]string{"main.go": "package main\n\nimport \"example.com/mid\"\n\nfunc main() { mid.Run() }\n"})
	if len(g.missing) != 0 {
		t.Errorf("missing: %v", g.missing)
	}
}

// The files of all platforms together can import each other in a circle,
// which no single build does. That once kept PackGO busy for ever.
func TestCircleOfPlatforms(t *testing.T) {
	g := graph(t, map[string]string{
		"example.com/mid@v1.0.0/mid.go":        "package mid\n\nimport \"example.com/mid/a\"\n\nfunc Run() { a.Run() }\n",
		"example.com/mid@v1.0.0/a/a_linux.go":  "package a\n\nimport \"example.com/mid/b\"\n\nfunc Run() { b.Run() }\n",
		"example.com/mid@v1.0.0/b/b_darwin.go": "package b\n\nimport \"example.com/mid/a\"\n\nfunc Run() { a.Run() }\n",
	}, map[string]string{"main.go": "package main\n\nimport \"example.com/mid\"\n\nfunc main() { mid.Run() }\n"})
	if n := g.Packages(); n != 3 {
		t.Errorf("%d packages, want 3", n)
	}
}

func TestFind(t *testing.T) {
	for _, c := range []struct {
		src, local string
		want       int
	}{
		{"x := weak.Bad()", "weak", 5}, {"weak.\n\tBad()", "weak", 0}, {"tweak.Bad()", "weak", -1}, {"weak.Badly()", "weak", -1}, {"Bad()", "weak", -1},
		{"weak.Fine(); weak.Bad()", "weak", 13}, {"Bad()", ".", 0}, {"x.Bad()", ".", 2}, {"NotBad()", ".", -1}, {"weak Bad", "weak", -1},
	} {
		if got := find([]byte(c.src), c.local, "Bad"); got != c.want {
			t.Errorf("%q as %s: %d, want %d", c.src, c.local, got, c.want)
		}
	}
	if at, name := method([]byte("a.Fine(); b.\n Explode()"), []string{"Gone", "Explode"}); at != 14 || name != "Explode" {
		t.Errorf("method: %d %s", at, name)
	}
}
