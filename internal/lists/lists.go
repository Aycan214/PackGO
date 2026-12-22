// Package lists holds public lists that are built into PackGO. NOTICE: both
// come from MIT-licensed packages, see THIRD_PARTY_NOTICES.md.
package lists

import (
	_ "embed"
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
