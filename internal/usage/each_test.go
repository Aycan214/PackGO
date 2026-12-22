package usage

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The slow expressions that pathsIn and steps stand for.
var (
	filePath  = regexp.MustCompile(`[\w$@.+~#-]*(?:[/\\]+[\w$@.+~#-]+)+`)
	splitPath = regexp.MustCompile(`[/\\]+`)
)

func TestPathsIn(t *testing.T) {
	check := func(text string) {
		var got, want []string
		pathsIn([]byte(text), func(from, to int) { got = append(got, text[from:to]) })
		for _, at := range filePath.FindAllStringIndex(text, -1) {
			want = append(want, text[at[0]:at[1]])
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
		for _, p := range want {
			if a, b := steps(p), splitPath.Split(p, -1); !slices.Equal(a, b) {
				t.Errorf("%q: steps %q, want %q", p, a, b)
			}
		}
	}
	for _, text := range []string{"", "a", "a/b", "/a", "//a/", "x a/b/c.ts, './d'", `C:\\a\b`, "a//b", "ü/a/é", "/ /", "https://x.y/z?a=b/c"} {
		check(text)
	}
	const letters = "ab./\\ '\"@:ü-/\n"
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		var b strings.Builder
		for range r.IntN(24) {
			b.WriteByte(letters[r.IntN(len(letters))])
		}
		check(b.String())
	}
}

func TestByFolder(t *testing.T) {
	files := map[string]bool{"a/b/c/x.ts": true, "b/c/y.ts": true, "z.ts": true, "c/c/c/w.ts": true, "ab/c/v.ts": true}
	got := byFolder(files)
	for _, dir := range []string{"a", "b", "c", "a/b", "b/c", "a/b/c", "c/c", "c/c/c", "a/c", "ab", "x.ts", "../a", "z.ts"} {
		var want []string
		for f := range files {
			if strings.HasPrefix(f, dir+"/") || strings.Contains(f, "/"+dir+"/") {
				want = append(want, f)
			}
		}
		have := slices.Clone(got[dir])
		slices.Sort(have)
		slices.Sort(want)
		if !slices.Equal(have, want) {
			t.Errorf("%s: %q, want %q", dir, have, want)
		}
	}
}

func BenchmarkPathsIn(b *testing.B) {
	text := []byte(strings.Repeat(`import { a } from "../lib/a"; const x = {"some": "text", "url": "https://example.org/a/b"}; `, 1000))
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		pathsIn(text, func(int, int) {})
	}
}

func TestToolsOf(t *testing.T) {
	if len(configOf) > 64 {
		t.Fatal("toolsOf has 64 bits for configOf")
	}
	parts := []string{"src", "a.ts", "patches", "x.patch", ".husky", "pre-commit", ".storybook", "main.js", "vite.config.ts", ".eslintrc", "nx.json", "webpack.prod.js", "Gulpfile.js", ".changeset", "app.json", "codegen.yml", "x.vue", "README.md", "release-it", ".release-it.json", "tsconfig.base.json"}
	r := rand.New(rand.NewPCG(3, 4))
	var dirs sync.Map
	for range 20000 {
		var seg []string
		for range 1 + r.IntN(4) {
			seg = append(seg, parts[r.IntN(len(parts))])
		}
		file := strings.Join(seg, "/")
		var want []string
		for _, c := range configOf {
			if c.file.MatchString(file) {
				want = append(want, c.tool...)
			}
		}
		if got := toolsOf(file, &dirs); !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", file, got, want)
		}
	}
}
