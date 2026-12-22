package usage

import (
	"context"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/project"
)

// GoResult is the usage of one go.mod.
type GoResult struct {
	Result
	// Imports are the places of every import path outside of the module,
	// standard library included.
	Imports map[string][]Place
	// Files are the module's Go files that a build or test can use.
	Files []string
}

// AnalyzeGo works out which required modules the code imports. Like go mod
// tidy it looks at every platform and build tag except "ignore", so that a
// module only Windows needs is not called unused on Linux.
func AnalyzeGo(ctx context.Context, p *inventory.Project, t *project.Tree) (map[*inventory.Manifest]*GoResult, error) {
	out := map[*inventory.Manifest]*GoResult{}
	byDir := map[string]*GoResult{}
	for _, m := range p.Manifests {
		if m.Ecosystem != inventory.Go || m.Problem != "" {
			continue
		}
		r := &GoResult{Result: Result{Manifest: m, Uses: map[string]*Use{}}, Imports: map[string][]Place{}}
		for _, d := range m.Deps {
			r.Uses[d.Name] = &Use{Dep: d}
		}
		out[m], byDir[m.Dir] = r, r
	}
	if len(out) == 0 {
		return out, nil
	}
	// A folder with a go.mod of its own is another module, also if PackGO
	// doesn't check that one.
	other := map[string]bool{}
	for _, s := range p.Skipped {
		if path.Base(s) == "go.mod" {
			other[folder(s)] = true
		}
	}
	for _, f := range t.Files {
		if !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var r *GoResult
		for d := folder(f.Path); ; d = folder(d) {
			if r = byDir[d]; r != nil || other[d] || d == "" {
				break
			}
		}
		// The module itself may lie in a folder that the go command would not
		// look into from above, such as .github/tool.
		if r == nil || !goSees(strings.TrimPrefix(strings.TrimPrefix(f.Path, r.Manifest.Dir), "/")) {
			continue
		}
		src, err := t.Read(f.Path)
		if err != nil || !Buildable(src) {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, f.Path, src, parser.ImportsOnly|parser.SkipObjectResolution)
		if file == nil || (err != nil && len(file.Imports) == 0) {
			continue
		}
		r.Sources++
		r.Files = append(r.Files, f.Path)
		for _, i := range file.Imports {
			spec, err := strconv.Unquote(i.Path.Value)
			if err != nil || spec == "C" {
				continue
			}
			at := Place{f.Path, fset.Position(i.Pos()).Line}
			if within(spec, r.Manifest.Name) {
				continue
			}
			r.Imports[spec] = append(r.Imports[spec], at)
			mod := moduleOf(spec, r.Uses)
			switch {
			case mod == nil:
			case strings.HasSuffix(f.Path, "_test.go"):
				note(&mod.Tests, at)
			default:
				note(&mod.Code, at)
			}
		}
	}
	gone := findGone(p, t)
	for m, r := range out {
		r.Gone = goneFor(m, gone)
		for _, tool := range m.Go.Tools {
			if u := moduleOf(tool, r.Uses); u != nil {
				u.other(Place{File: m.Path, Line: u.Dep.Line}, "tool")
			}
		}
		for _, u := range r.Uses {
			// A go.mod without Go files holds something else, such as Hugo themes.
			if r.Sources > 0 && u.Dep.Group == inventory.Prod && len(u.Code)+len(u.Tests)+len(u.Other) == 0 {
				u.Verdict = Unused
				if g := r.Gone; g != nil {
					u.Verdict, u.Reason, u.Args = ProbablyUnused, g.Reason, g.Args
				}
			}
		}
		for spec, places := range r.Imports {
			if !external(spec) || moduleOf(spec, r.Uses) != nil || slices.ContainsFunc(p.Work, func(w string) bool { return within(spec, w) }) {
				continue
			}
			r.Missing = append(r.Missing, Missing{Name: spec, Places: places})
		}
		slices.SortFunc(r.Missing, func(a, b Missing) int { return strings.Compare(a.Name, b.Name) })
	}
	return out, nil
}

// goSees reports whether the go command looks at a file at all.
func goSees(file string) bool {
	for _, s := range strings.Split(file, "/") {
		if s[0] == '_' || s[0] == '.' || s == "testdata" {
			return false
		}
	}
	return true
}

// external reports whether an import path belongs to a module, not to the
// standard library, whose paths have no dot in the first part.
func external(spec string) bool {
	first, _, _ := strings.Cut(spec, "/")
	return strings.Contains(first, ".")
}

func within(spec, module string) bool {
	return module != "" && (spec == module || strings.HasPrefix(spec, module+"/"))
}

// moduleOf finds the required module with the longest path that holds a
// package.
func moduleOf(spec string, uses map[string]*Use) *Use {
	for d := spec; d != "." && d != "/"; d = path.Dir(d) {
		if u := uses[d]; u != nil {
			return u
		}
	}
	return nil
}

// Buildable evaluates the //go:build line the way go mod tidy does: every tag
// may be set or not, except "ignore", which never is. never names further
// tags that no build sets.
func Buildable(src []byte, never ...string) bool {
	never = append(never, "ignore")
	old := true
	for line := range strings.Lines(string(src)) {
		text := strings.TrimSpace(line)
		if constraint.IsGoBuild(text) {
			x, err := constraint.Parse(text)
			return err != nil || possible(x, true, never)
		}
		if constraint.IsPlusBuild(text) { // the form before Go 1.17
			if x, err := constraint.Parse(text); err == nil && !possible(x, true, never) {
				old = false
			}
		}
		if strings.HasPrefix(text, "package ") {
			break
		}
	}
	return old
}

func possible(x constraint.Expr, want bool, never []string) bool {
	switch x := x.(type) {
	case *constraint.TagExpr:
		return !want || !slices.Contains(never, x.Tag)
	case *constraint.NotExpr:
		return possible(x.X, !want, never)
	case *constraint.AndExpr:
		if !want {
			return possible(x.X, false, never) || possible(x.Y, false, never)
		}
		return possible(x.X, true, never) && possible(x.Y, true, never)
	case *constraint.OrExpr:
		if !want {
			return possible(x.X, false, never) && possible(x.Y, false, never)
		}
		return possible(x.X, true, never) || possible(x.Y, true, never)
	}
	return true
}
