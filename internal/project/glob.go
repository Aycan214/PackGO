package project

import (
	"path"
	"strings"
)

// matchPath matches a slash-separated path against a pattern in which "*"
// stands for anything inside one segment and "**" for any number of segments.
func matchPath(pattern, name string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(name, "/"))
}

func matchSegments(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 1 {
				return true
			}
			for i := range name {
				if matchSegments(pat[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if ok, err := path.Match(pat[0], name[0]); err != nil || !ok {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}

// matchWorkspace reports whether a folder is a member of a workspace.
// Patterns are those of npm, Yarn, pnpm and Bun: "packages/*", "apps/**",
// "!packages/old".
func matchWorkspace(patterns []string, dir string) bool {
	in := false
	for _, p := range patterns {
		p, not := strings.CutPrefix(strings.TrimSpace(p), "!")
		p = strings.Trim(strings.TrimPrefix(p, "./"), "/")
		for _, alt := range braces(p) {
			if alt == dir || matchPath(alt, dir) {
				in = !not
			}
		}
	}
	return in
}

// braces expands "a/{b,c}" to "a/b" and "a/c".
func braces(p string) []string {
	i := strings.IndexByte(p, '{')
	j := strings.IndexByte(p, '}')
	if i < 0 || j < i || strings.Count(p, "{") > 4 {
		return []string{p}
	}
	var out []string
	for _, alt := range strings.Split(p[i+1:j], ",") {
		out = append(out, braces(p[:i]+alt+p[j+1:])...)
	}
	return out
}

// ignoreRule is one line of a .gitignore file.
type ignoreRule struct {
	base     string // folder of the .gitignore, "" for the root
	pattern  []string
	not, dir bool
	anywhere bool // no slash in the pattern: any folder below base
}

func parseIgnore(data, base string) []ignoreRule {
	var out []ignoreRule
	for line := range strings.Lines(data) {
		p := strings.TrimRight(line, " \t\r\n")
		if p == "" || p[0] == '#' {
			continue
		}
		r := ignoreRule{base: base}
		p, r.not = strings.CutPrefix(p, "!")
		p, r.dir = strings.CutSuffix(p, "/")
		p = strings.TrimPrefix(p, `\`)
		r.anywhere = !strings.Contains(p, "/")
		p = strings.TrimPrefix(p, "/")
		if p == "" {
			continue
		}
		r.pattern = strings.Split(strings.ReplaceAll(p, "[!", "[^"), "/")
		out = append(out, r)
	}
	return out
}

// ignored applies the rules in order; the last one that matches decides.
func ignored(rules []ignoreRule, rel string, isDir bool) bool {
	out := false
	for _, r := range rules {
		if r.not != out || (r.dir && !isDir) {
			continue // it could not change the answer
		}
		name := rel
		if r.base != "" {
			var ok bool
			if name, ok = strings.CutPrefix(rel, r.base+"/"); !ok {
				continue
			}
		}
		if r.anywhere {
			name = path.Base(name)
		}
		if matchSegments(r.pattern, strings.Split(name, "/")) {
			out = !r.not
		}
	}
	return out
}
