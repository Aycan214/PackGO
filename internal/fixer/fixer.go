// Package fixer repairs what can be repaired without a package manager:
// unused packages leave package.json, package-lock.json and go.mod, and
// packages in the wrong list move. It changes text in place, so that a file
// keeps its format, keeps a copy of everything it changes and can take it
// back.
package fixer

import (
	"bytes"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/Aycan214/packgo/internal/audit"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsontree"
	"github.com/Aycan214/packgo/internal/scanner"
)

// Edit is the new content of a file.
type Edit struct {
	Path          string // relative to the project, with slashes
	Before, After []byte
}

// Change is one thing the edits do.
type Change struct {
	Action   string // remove or move
	Package  string
	Manifest string
	Finding  *scanner.Finding
	// Leaves is how many packages the lock file loses with it. It stands with
	// the first change of a manifest.
	Leaves int
}

// Set is everything that can be repaired.
type Set struct {
	Edits   []Edit
	Changes []Change
	// Relock are commands that have to follow, because PackGO doesn't write
	// this kind of lock file.
	Relock []string
}

// Build works out the edits. Only findings that PackGO is sure about are
// repaired.
func Build(res *audit.Result, relock func(*inventory.Manifest) string) (*Set, error) {
	s := &Set{}
	type job struct{ remove, move []*inventory.Dependency }
	jobs := map[*inventory.Manifest]*job{}
	for i := range res.Report.Findings {
		f := &res.Report.Findings[i]
		m, d := find(res, f)
		if d == nil || len(d.Also) > 0 {
			continue
		}
		if jobs[m] == nil {
			jobs[m] = &job{}
		}
		switch {
		case (f.RuleID == "hygiene.unused" || f.RuleID == "hygiene.unused-dev") && f.Confidence == scanner.ConfidenceConfirmed:
			jobs[m].remove = append(jobs[m].remove, d)
			s.Changes = append(s.Changes, Change{Action: "remove", Package: d.Name, Manifest: m.Path, Finding: f})
		case f.RuleID == "hygiene.dev-in-production" && !f.NeedsReview():
			jobs[m].move = append(jobs[m].move, d)
			s.Changes = append(s.Changes, Change{Action: "move", Package: d.Name, Manifest: m.Path, Finding: f})
		}
	}
	texts := map[string][]byte{} // what each file becomes
	load := func(file string) ([]byte, error) {
		if texts[file] == nil {
			data, err := res.Tree.Read(file)
			if err != nil {
				return nil, err
			}
			s.Edits = append(s.Edits, Edit{Path: file, Before: data})
			texts[file] = data
		}
		return texts[file], nil
	}
	for _, m := range res.Input.Project.Manifests {
		j := jobs[m]
		if j == nil || len(j.remove)+len(j.move) == 0 {
			continue
		}
		data, err := load(m.Path)
		if err != nil {
			return nil, err
		}
		if m.Ecosystem == inventory.Go {
			if texts[m.Path], err = goMod(data, j.remove); err != nil {
				return nil, fmt.Errorf("%s: %w", m.Path, err)
			}
			s.relock(relock(m))
			continue
		}
		if texts[m.Path], err = manifest(data, nil, j.remove, j.move); err != nil {
			return nil, fmt.Errorf("%s: %w", m.Path, err)
		}
		if m.Lock == nil {
			continue
		}
		if m.Lock.Kind != "package-lock.json" && m.Lock.Kind != "npm-shrinkwrap.json" || m.Lock.Format == "1" {
			s.relock(relock(m))
			continue
		}
		if data, err = load(m.Lock.Path); err != nil {
			return nil, err
		}
		if texts[m.Lock.Path], err = manifest(data, []string{"packages", below(m, m.Lock)}, j.remove, j.move); err != nil {
			return nil, fmt.Errorf("%s: %w", m.Lock.Path, err)
		}
	}
	for i := range s.Edits {
		if file := s.Edits[i].Path; path.Base(file) == "package-lock.json" || path.Base(file) == "npm-shrinkwrap.json" {
			after, gone, err := tidy(s.Edits[i].Before, texts[file])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			texts[file] = after
			for j, c := range s.Changes {
				if c.Action == "remove" && slices.ContainsFunc(res.Input.Project.Manifests, func(m *inventory.Manifest) bool {
					return m.Path == c.Manifest && m.Lock != nil && m.Lock.Path == file
				}) {
					s.Changes[j].Leaves = gone
					break
				}
			}
		}
	}
	for i := range s.Edits {
		e := &s.Edits[i]
		e.After = texts[e.Path]
		if strings.HasSuffix(e.Path, ".json") {
			if _, err := jsontree.Parse(e.After); err != nil {
				return nil, fmt.Errorf("%s would not be valid any more: %w", e.Path, err)
			}
		}
	}
	s.Edits = slices.DeleteFunc(s.Edits, func(e Edit) bool { return bytes.Equal(e.Before, e.After) })
	return s, nil
}

func (s *Set) relock(command string) {
	if command != "" && !slices.Contains(s.Relock, command) {
		s.Relock = append(s.Relock, command)
	}
}

// find returns the declaration a finding is about.
func find(res *audit.Result, f *scanner.Finding) (*inventory.Manifest, *inventory.Dependency) {
	if f.Package == nil {
		return nil, nil
	}
	for _, m := range res.Input.Project.Manifests {
		if m.Path != f.URL {
			continue
		}
		for _, d := range m.Deps {
			if d.Line == f.Line && d.Real == f.Package.Name {
				return m, d
			}
		}
	}
	return nil, nil
}

// below is the key of a manifest in "packages" of its lock file.
func below(m *inventory.Manifest, l *inventory.Lockfile) string {
	if dir := path.Dir(l.Path); dir != "." {
		return strings.TrimPrefix(strings.TrimPrefix(m.Dir, dir), "/")
	}
	return m.Dir
}

func goMod(data []byte, remove []*inventory.Dependency) ([]byte, error) {
	f, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, err
	}
	for _, d := range remove {
		if err := f.DropRequire(d.Name); err != nil {
			return nil, err
		}
	}
	f.Cleanup()
	return f.Format()
}

// cut is a range of bytes to take out, with what comes in its place.
type cut struct {
	from, to int
	text     string
}

func apply(src string, cuts []cut) []byte {
	slices.SortStableFunc(cuts, func(a, b cut) int { return a.from - b.from })
	var b strings.Builder
	at := 0
	for _, c := range cuts {
		if c.from < at { // inside of what is gone already
			continue
		}
		b.WriteString(src[at:c.from])
		b.WriteString(c.text)
		at = c.to
	}
	b.WriteString(src[at:])
	return []byte(b.String())
}

// without cuts members out of an object. The object itself stays, empty if
// need be.
func without(obj *jsontree.Node, gone func(jsontree.Member) bool) []cut {
	var cuts []cut
	last := -1 // the member kept last
	for i := 0; i < len(obj.Members); i++ {
		if !gone(obj.Members[i]) {
			last = i
			continue
		}
		j := i
		for j+1 < len(obj.Members) && gone(obj.Members[j+1]) {
			j++
		}
		switch {
		case j+1 < len(obj.Members):
			cuts = append(cuts, cut{from: obj.Members[i].Start, to: obj.Members[j+1].Start})
		case last >= 0:
			cuts = append(cuts, cut{from: obj.Members[last].Value.End, to: obj.Members[j].Value.End})
		default:
			cuts = append(cuts, cut{from: obj.Start + 1, to: obj.End - 1})
		}
		i = j
	}
	return cuts
}

var sections = map[inventory.Group]string{inventory.Prod: "dependencies", inventory.Dev: "devDependencies", inventory.Optional: "optionalDependencies"}

// manifest changes package.json, or the copy of it that stands in a lock
// file at the path at.
func manifest(data []byte, at []string, remove, move []*inventory.Dependency) ([]byte, error) {
	src := string(data)
	parse := func() (*jsontree.Node, error) {
		n, err := jsontree.Parse([]byte(src))
		if err != nil {
			return nil, err
		}
		for _, k := range at {
			if n = n.Get(k); n == nil {
				return nil, fmt.Errorf("no entry %q", k)
			}
		}
		return n, nil
	}
	root, err := parse()
	if err != nil {
		return nil, err
	}
	names := map[string][]string{} // to take out, by section
	for _, d := range append(slices.Clone(remove), move...) {
		sec := sections[d.Group]
		if sec == "" || root.Get(sec).Get(d.Name) == nil {
			return nil, fmt.Errorf("%s is not where it was expected", d.Name)
		}
		names[sec] = append(names[sec], d.Name)
	}
	var in []jsontree.Member // the moved members
	for _, d := range move {
		in = append(in, *root.Get(sections[d.Group]).Member(d.Name))
	}
	values := map[string]string{}
	for _, m := range in {
		values[m.Key] = src[m.Start:m.Value.End]
	}
	var cuts []cut
	whole := map[string]bool{}
	for sec, list := range names {
		gone := func(m jsontree.Member) bool { return slices.Contains(list, m.Key) }
		obj := root.Get(sec)
		if !slices.ContainsFunc(obj.Members, func(m jsontree.Member) bool { return !gone(m) }) {
			whole[sec] = true // an empty list goes as well, as npm does it
			continue
		}
		cuts = append(cuts, without(obj, gone)...)
	}
	cuts = append(cuts, without(root, func(m jsontree.Member) bool { return whole[m.Key] })...)
	src = string(apply(src, cuts))
	if len(values) == 0 {
		return []byte(src), nil
	}
	if root, err = parse(); err != nil {
		return nil, err
	}
	keys := slices.Sorted(maps.Keys(values))
	target := root.Get("dependencies")
	if target == nil {
		// Before devDependencies, or at the end.
		eol, indent := style(src, root)
		text := `"dependencies": {`
		for i, k := range keys {
			if i > 0 {
				text += ","
			}
			text += eol + indent + indent2(indent) + values[k]
		}
		text += eol + indent + "}"
		if dev := root.Member("devDependencies"); dev != nil {
			return apply(src, []cut{{dev.Start, dev.Start, text + "," + eol + indent}}), nil
		}
		if n := len(root.Members); n > 0 {
			end := root.Members[n-1].Value.End
			return apply(src, []cut{{end, end, "," + eol + indent + text}}), nil
		}
		return nil, fmt.Errorf("no place for dependencies")
	}
	eol, indent := style(src, target)
	cuts = nil
	for _, k := range keys {
		i := slices.IndexFunc(target.Members, func(m jsontree.Member) bool { return m.Key > k })
		switch {
		case i >= 0:
			at := target.Members[i].Start
			cuts = append(cuts, cut{at, at, values[k] + "," + eol + indent})
		case len(target.Members) > 0:
			end := target.Members[len(target.Members)-1].Value.End
			cuts = append(cuts, cut{end, end, "," + eol + indent + values[k]})
		default:
			return nil, fmt.Errorf("dependencies is empty")
		}
	}
	return apply(src, cuts), nil
}

// style finds how the members of an object are laid out: the line break and
// the indentation in front of the first one.
func style(src string, obj *jsontree.Node) (eol, indent string) {
	if len(obj.Members) == 0 {
		return "\n", "  "
	}
	i := strings.LastIndexByte(src[:obj.Members[0].Start], '\n')
	if i < obj.Start { // all on one line
		return " ", ""
	}
	eol = "\n"
	if i > 0 && src[i-1] == '\r' {
		eol = "\r\n"
	}
	return eol, src[i+1 : obj.Members[0].Start]
}

// indent2 is one more step of the same indentation.
func indent2(indent string) string {
	if strings.HasPrefix(indent, "\t") {
		return "\t"
	}
	if len(indent) >= 4 && len(indent)%4 == 0 {
		return "    "
	}
	return "  "
}

// Title says what a change does.
func (c Change) Title() string {
	if c.Action == "move" {
		return i18n.Tf("Move %s to dependencies in %s", c.Package, c.Manifest)
	}
	return i18n.Tf("Remove %s from %s", c.Package, c.Manifest)
}
