package rules

import (
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/scanner"
)

// class orders licenses by how much they ask for.
type class int

const (
	permissive class = iota
	unknown
	copyleft
	restrictive
)

// classify judges one license identifier.
func classify(id string) class {
	l := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(l, "AGPL"), strings.HasPrefix(l, "SSPL"), strings.HasPrefix(l, "BUSL"), strings.HasPrefix(l, "BSL-1.1"), strings.HasPrefix(l, "ELASTIC"),
		strings.HasPrefix(l, "CC-BY-NC"), strings.HasPrefix(l, "POLYFORM"), strings.HasPrefix(l, "FSL-"), strings.HasPrefix(l, "RPL-"), strings.HasPrefix(l, "OSL-"), strings.Contains(l, "COMMONS-CLAUSE"):
		return restrictive
	case strings.HasPrefix(l, "GPL"):
		return copyleft
	case l == "" || l == "NON-STANDARD" || l == "UNKNOWN" || l == "UNLICENSED" || l == "NOASSERTION" || strings.HasPrefix(l, "SEE LICENSE"):
		return unknown
	}
	return permissive
}

// judge evaluates an SPDX expression. Of alternatives (OR) the easiest one
// counts, of conditions that apply together (AND) the hardest.
func judge(expr string) class {
	p := &expression{words: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(expr))}
	if len(p.words) == 0 {
		return unknown
	}
	if up := strings.ToUpper(expr); strings.HasPrefix(up, "SEE LICENSE") {
		return unknown
	}
	return p.or()
}

type expression struct {
	words []string
	i     int
}

func (p *expression) next(word string) bool {
	if p.i < len(p.words) && strings.EqualFold(p.words[p.i], word) {
		p.i++
		return true
	}
	return false
}

func (p *expression) or() class {
	c := p.and()
	for p.next("OR") || p.next("/") {
		c = min(c, p.and())
	}
	return c
}

func (p *expression) and() class {
	c := p.one()
	for p.next("AND") {
		c = max(c, p.one())
	}
	return c
}

func (p *expression) one() class {
	if p.next("(") {
		c := p.or()
		p.next(")")
		return c
	}
	if p.i >= len(p.words) {
		return unknown
	}
	id := p.words[p.i]
	p.i++
	c := classify(id)
	if p.next("WITH") {
		p.i++
		if c == copyleft {
			return permissive // linking exceptions are made for this case
		}
	}
	return c
}

// License is what is known about a package's license.
func (in *Input) License(pkg *inventory.Package) string {
	if l := in.Facts.Infos[facts.Key(pkg)].Licenses; len(l) > 0 && !slices.Contains(l, "non-standard") {
		return strings.Join(l, " AND ")
	}
	if v := in.Facts.NPM[pkg.ID()]; v != nil && v.License != "" {
		return v.License
	}
	return pkg.License
}

func (r *run) licenses() {
	var none []scanner.PackageRef
	own := judge(r.OwnLicense)
	for _, pkg := range r.packages() {
		if r.scope(pkg) == development || r.buildOnly(pkg) || pkg.Source == inventory.FromProject || pkg.Source == inventory.FromPath {
			continue
		}
		if _, private := r.Facts.Private[pkg]; private && pkg.License == "" {
			continue // counted in the coverage
		}
		l := r.License(pkg)
		if rejected(l, r.Options.LicenseDeny, r.Options.LicenseAllow) {
			f := r.found("license.not-allowed", pkg)
			f.Evidence = scanner.Clean(l)
			if l == "" {
				f.Evidence = i18n.T("no license named")
			}
			r.add(f)
			continue
		}
		if len(r.Options.LicenseAllow) > 0 {
			continue // the project has decided what it accepts
		}
		switch c := judge(l); {
		case c == unknown:
			info := r.Facts.Infos[facts.Key(pkg)]
			if !info.Known && r.Facts.NPM[pkg.ID()] == nil {
				continue // nobody could be asked
			}
			none = append(none, r.ref(pkg))
		case c <= own && c != permissive:
			// The project's own license asks for as much.
		case c == restrictive:
			f := r.found("license.restrictive", pkg)
			f.Confidence = scanner.ConfidenceLikely
			f.Evidence = scanner.Clean(l)
			r.add(f)
		case c == copyleft:
			f := r.found("license.copyleft", pkg)
			f.Confidence = scanner.ConfidenceLikely
			f.Evidence = scanner.Clean(l)
			r.add(f)
		}
	}
	if len(none) > 0 {
		f := r.group("license.unknown", scanner.Place{File: r.Project.Manifests[0].Path}, none, "all")
		f.Confidence = scanner.ConfidenceLikely
		r.add(f)
	}
}

// rejected applies the project's own lists to an expression: one allowed
// alternative is enough.
func rejected(expr string, deny, allow []string) bool {
	if len(deny)+len(allow) == 0 {
		return false
	}
	has := func(list []string, id string) bool {
		return slices.ContainsFunc(list, func(l string) bool {
			return strings.EqualFold(l, id) || scanner.Glob(strings.ToUpper(l), strings.ToUpper(id))
		})
	}
	bad := func(part string) bool {
		ids := strings.FieldsFunc(part, func(r rune) bool { return r == ' ' || r == '(' || r == ')' })
		if len(ids) == 0 {
			return len(allow) > 0
		}
		for i, id := range ids {
			if strings.EqualFold(id, "AND") || strings.EqualFold(id, "WITH") || i > 0 && strings.EqualFold(ids[i-1], "WITH") {
				continue
			}
			if has(deny, id) || len(allow) > 0 && !has(allow, id) {
				return true
			}
		}
		return false
	}
	for _, part := range strings.Split(strings.ReplaceAll(expr, " or ", " OR "), " OR ") {
		if !bad(part) {
			return false
		}
	}
	return true
}
