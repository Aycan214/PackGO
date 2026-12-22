package gomod

import (
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
)

const mod = `module example.com/app

go 1.25.0

toolchain go1.26.3

require (
	example.com/a v1.0.0
	example.com/b v1.2.0 // indirect
	example.com/c v0.3.0
	example.com/d v1.0.0
)

tool example.com/a/cmd/gen

exclude example.com/a v0.9.0

replace example.com/c => ../c

replace example.com/d => example.org/fork v1.0.1

replace example.com/b v1.1.0 => example.org/other v1.0.0
`

func TestParse(t *testing.T) {
	m := Parse([]byte(mod), "sub/go.mod", "sub")
	if m.Problem != "" || m.Name != "example.com/app" || m.Dir != "sub" || len(m.Deps) != 4 {
		t.Fatalf("%+v", m)
	}
	if m.Go.GoVersion != "1.25.0" || m.Go.Toolchain != "1.26.3" || m.Go.GoLine != 5 || m.Go.Excludes != 1 || !slices.Equal(m.Go.Tools, []string{"example.com/a/cmd/gen"}) {
		t.Errorf("%+v", m.Go)
	}
	if d := m.Deps[0]; d.Group != inventory.Prod || d.Line != 8 || d.Range != "v1.0.0" {
		t.Errorf("%+v", d)
	}
	if m.Deps[1].Group != inventory.Indirect {
		t.Errorf("%+v", m.Deps[1])
	}
}

func TestParseProblems(t *testing.T) {
	for _, src := range []string{"module x\n\nrequire (\n\texample.com/a\n)\n", "<<<<<<< HEAD\nmodule x\n", "module x\nrequire example.com/a v1\nrequire"} {
		if m := Parse([]byte(src), "go.mod", ""); !strings.HasPrefix(m.Problem, "line ") {
			t.Errorf("%q: problem %q", src, m.Problem)
		}
	}
}

func TestLock(t *testing.T) {
	m := Parse([]byte(mod), "go.mod", "")
	l := Lock(m, []byte("example.com/a v1.0.0 h1:aaa=\nexample.com/a v1.0.0/go.mod h1:bbb=\n\nexample.org/fork v1.0.1 h1:fff=\n"), "go.sum")
	if l.Problem != "" {
		t.Fatal(l.Problem)
	}
	var got []string
	for _, p := range l.Packages {
		got = append(got, p.Name+"@"+p.Version+" "+p.Integrity)
	}
	// c is a folder, d is built from its fork, and the replacement of b is
	// for another version.
	want := []string{"example.com/a@v1.0.0 h1:aaa=", "example.com/b@v1.2.0 ", "example.org/fork@v1.0.1 h1:fff="}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if m.Deps[2].Source != inventory.FromPath || m.Deps[2].Package != nil {
		t.Errorf("%+v", m.Deps[2])
	}
	for sum, problem := range map[string]string{
		"example.com/a v1.0.0\n":                                    "line 1: expected module, version and checksum",
		"example.com/a v1.0.0 h1:a=\n<<<<<<< HEAD\n":                "it still has Git merge conflict markers (<<<<<<<)",
		"example.com/a v1.0.0 h1:a=\n=======\n>>>>>>> other line\n": "it still has Git merge conflict markers (<<<<<<<)",
	} {
		if l := Lock(m, []byte(sum), "go.sum"); l.Problem != problem || l.Fix == "" {
			t.Errorf("%q: %q", sum, l.Problem)
		}
	}
}

func TestParseWork(t *testing.T) {
	got, err := ParseWork([]byte("go 1.26\n\nuse (\n\t.\n\t./api\n\t./tools/gen/\n)\n"))
	if err != nil || !slices.Equal(got, []string{".", "api", "tools/gen"}) {
		t.Errorf("%q %v", got, err)
	}
	if _, err := ParseWork([]byte("use (")); err == nil {
		t.Error("accepted")
	}
}
