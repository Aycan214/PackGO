// Package semver compares versions and matches ranges the way npm does
// (node-semver's rules, including its treatment of pre-releases), which
// differs from Go's and from the semver.org specification.
package semver

import (
	"cmp"
	"strconv"
	"strings"
)

// Version is a parsed version.
type Version struct {
	Major, Minor, Patch uint64
	Pre                 string // "beta.1", without the dash
}

// maxInt is Number.MAX_SAFE_INTEGER; node-semver rejects bigger parts.
const maxInt = 1<<53 - 1

// Parse reads "1.2.3-beta.1+build". A leading "v" is accepted.
func Parse(s string) (Version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		if !validIdentifiers(s[i+1:], false) {
			return Version{}, false
		}
		s = s[:i]
	}
	var v Version
	if i := strings.IndexByte(s, '-'); i >= 0 {
		v.Pre = s[i+1:]
		if !validIdentifiers(v.Pre, true) {
			return Version{}, false
		}
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	for i, dst := range []*uint64{&v.Major, &v.Minor, &v.Patch} {
		n, ok := number(parts[i])
		if !ok {
			return Version{}, false
		}
		*dst = n
	}
	return v, true
}

func number(s string) (uint64, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') || !digits(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && n <= maxInt
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func validIdentifiers(s string, pre bool) bool {
	for _, id := range strings.Split(s, ".") {
		if id == "" || (pre && len(id) > 1 && id[0] == '0' && digits(id)) {
			return false
		}
		for i := 0; i < len(id); i++ {
			if c := id[i]; !(c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
		}
	}
	return true
}

// String is the version without build metadata.
func (v Version) String() string {
	s := strconv.FormatUint(v.Major, 10) + "." + strconv.FormatUint(v.Minor, 10) + "." + strconv.FormatUint(v.Patch, 10)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}

// Compare returns -1, 0 or 1.
func (v Version) Compare(w Version) int {
	return cmp.Or(cmp.Compare(v.Major, w.Major), cmp.Compare(v.Minor, w.Minor), cmp.Compare(v.Patch, w.Patch), comparePre(v.Pre, w.Pre))
}

func (v Version) sameCore(w Version) bool {
	return v.Major == w.Major && v.Minor == w.Minor && v.Patch == w.Patch
}

func comparePre(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		if c := compareIdentifier(x[i], y[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x), len(y))
}

func compareIdentifier(a, b string) int {
	da, db := digits(a), digits(b)
	switch {
	case da && db: // without leading zeros, longer is bigger
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	case da:
		return -1
	case db:
		return 1
	}
	return cmp.Compare(a, b)
}

// Compare compares two version strings. ok is false if one isn't a version.
func Compare(a, b string) (c int, ok bool) {
	v, ok1 := Parse(a)
	w, ok2 := Parse(b)
	return v.Compare(w), ok1 && ok2
}

type comparator struct {
	op string // "", "<", "<=", ">", ">=" ("" is equal)
	v  Version
}

// Range is a parsed range such as "^1.2.0 || >=3".
type Range struct {
	sets [][]comparator // any set must match; an empty set matches everything
}

// ParseRange reads an npm range. It reports false for anything that is not a
// semver range: tags ("latest"), URLs, git and file references.
func ParseRange(s string) (Range, bool) {
	var r Range
	for _, alt := range strings.Split(s, "||") {
		set, ok := parseSet(strings.TrimSpace(alt))
		if !ok {
			return Range{}, false
		}
		r.sets = append(r.sets, set)
	}
	return r, true
}

func parseSet(s string) ([]comparator, bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return nil, true // "" is "*"
	}
	if len(f) == 3 && f[1] == "-" { // hyphen range: 1.2 - 2.3.4
		lo, ok1 := parsePartial(f[0])
		hi, ok2 := parsePartial(f[2])
		if !ok1 || !ok2 {
			return nil, false
		}
		var out []comparator
		if lo.n > 0 {
			out = append(out, comparator{">=", lo.version()})
		}
		switch hi.n {
		case 0:
		case 1:
			out = append(out, comparator{"<", Version{Major: hi.v.Major + 1, Pre: "0"}})
		case 2:
			out = append(out, comparator{"<", Version{Major: hi.v.Major, Minor: hi.v.Minor + 1, Pre: "0"}})
		default:
			out = append(out, comparator{"<=", hi.v})
		}
		return out, true
	}
	// Join an operator with the version after it: ">= 1.2" is ">=1.2".
	var terms []string
	for i := 0; i < len(f); i++ {
		t := f[i]
		for strings.Trim(t, "<>=~^") == "" && i+1 < len(f) {
			i++
			t += f[i]
		}
		terms = append(terms, t)
	}
	var out []comparator
	for _, t := range terms {
		c, ok := parseTerm(t)
		if !ok {
			return nil, false
		}
		out = append(out, c...)
	}
	return out, true
}

// partial is a version with possibly missing parts: "1", "1.2", "1.x".
type partial struct {
	v Version
	n int // how many of major, minor, patch are given
}

func (p partial) version() Version { return p.v }

func parsePartial(s string) (partial, bool) {
	s = strings.TrimPrefix(strings.TrimLeft(s, "="), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		if !validIdentifiers(s[i+1:], false) {
			return partial{}, false
		}
		s = s[:i]
	}
	var p partial
	core, pre, hasPre := strings.Cut(s, "-")
	if hasPre && !validIdentifiers(pre, true) {
		return partial{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return partial{}, false
	}
	open := false // after an x, the rest doesn't matter
	for i, part := range parts {
		if part == "x" || part == "X" || part == "*" || (part == "" && len(parts) == 1) {
			open = true
			continue
		}
		n, ok := number(part)
		if !ok {
			return partial{}, false
		}
		if open {
			continue
		}
		switch i {
		case 0:
			p.v.Major = n
		case 1:
			p.v.Minor = n
		case 2:
			p.v.Patch = n
		}
		p.n = i + 1
	}
	if p.n == 3 {
		p.v.Pre = pre
	}
	return p, true
}

func parseTerm(t string) ([]comparator, bool) {
	op := t[:len(t)-len(strings.TrimLeft(t, "<>=~^"))]
	p, ok := parsePartial(t[len(op):])
	if !ok {
		return nil, false
	}
	v := p.v
	nextMajor := Version{Major: v.Major + 1, Pre: "0"}
	nextMinor := Version{Major: v.Major, Minor: v.Minor + 1, Pre: "0"}
	switch op {
	case "", "=":
		switch p.n {
		case 0:
			return nil, true
		case 1:
			return []comparator{{">=", v}, {"<", nextMajor}}, true
		case 2:
			return []comparator{{">=", v}, {"<", nextMinor}}, true
		}
		return []comparator{{"", v}}, true
	case "~", "~>":
		switch p.n {
		case 0:
			return nil, true
		case 1:
			return []comparator{{">=", v}, {"<", nextMajor}}, true
		}
		return []comparator{{">=", v}, {"<", nextMinor}}, true
	case "^":
		switch {
		case p.n == 0:
			return nil, true
		case p.n == 1 || v.Major > 0:
			return []comparator{{">=", v}, {"<", nextMajor}}, true
		case p.n == 2 || v.Minor > 0:
			return []comparator{{">=", v}, {"<", nextMinor}}, true
		}
		return []comparator{{">=", v}, {"<", Version{Patch: v.Patch + 1, Pre: "0"}}}, true
	case ">":
		switch p.n {
		case 0:
			return []comparator{{"<", Version{Pre: "0"}}}, true // nothing
		case 1:
			return []comparator{{">=", Version{Major: v.Major + 1}}}, true
		case 2:
			return []comparator{{">=", Version{Major: v.Major, Minor: v.Minor + 1}}}, true
		}
		return []comparator{{">", v}}, true
	case ">=":
		if p.n == 0 {
			return nil, true
		}
		return []comparator{{">=", v}}, true
	case "<":
		if p.n == 0 {
			return []comparator{{"<", Version{Pre: "0"}}}, true // nothing
		}
		if p.n < 3 {
			v.Pre = "0"
		}
		return []comparator{{"<", v}}, true
	case "<=":
		switch p.n {
		case 0:
			return nil, true
		case 1:
			return []comparator{{"<", nextMajor}}, true
		case 2:
			return []comparator{{"<", nextMinor}}, true
		}
		return []comparator{{"<=", v}}, true
	}
	return nil, false
}

func (c comparator) match(v Version) bool {
	d := v.Compare(c.v)
	switch c.op {
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	}
	return d == 0
}

// Match reports whether v is in the range. Like npm, a pre-release only
// matches if the range names a pre-release of the same version.
func (r Range) Match(v Version) bool {
	for _, set := range r.sets {
		if matchSet(set, v) {
			return true
		}
	}
	return false
}

func matchSet(set []comparator, v Version) bool {
	for _, c := range set {
		if !c.match(v) {
			return false
		}
	}
	if v.Pre == "" {
		return true
	}
	for _, c := range set {
		if c.v.Pre != "" && c.v.sameCore(v) {
			return true
		}
	}
	return false
}

// Any reports whether the range has no upper bound for new major versions,
// such as "*", "" or ">=1".
func (r Range) Any() bool { return r.Match(Version{Major: maxInt}) }

// Max returns the highest of the versions that matches, or "".
func (r Range) Max(versions []string) string {
	best, out := Version{}, ""
	for _, s := range versions {
		if v, ok := Parse(s); ok && r.Match(v) && (out == "" || v.Compare(best) > 0) {
			best, out = v, s
		}
	}
	return out
}

// Satisfies reports whether version is in rng; ok is false when either can't
// be read.
func Satisfies(version, rng string) (match, ok bool) {
	v, ok1 := Parse(version)
	r, ok2 := ParseRange(rng)
	return ok1 && ok2 && r.Match(v), ok1 && ok2
}
