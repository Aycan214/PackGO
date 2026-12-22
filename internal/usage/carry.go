package usage

import (
	"slices"

	"github.com/Aycan214/packgo/internal/inventory"
)

// Many projects use packages that they do not list: ESLint settings name
// "@typescript-eslint/parser", and only "typescript-eslint" is listed, which
// brings it along. Such a package looks unused, but removing it breaks the
// project.

// lockedNames finds a package of the lock file by its commands and by the
// short names that tools accept.
type lockedNames struct {
	bins   map[string][]string
	shorts map[string][]lockedShort
}

// systemCommand are commands that packages offer and a computer has as well.
var systemCommand = map[string]bool{"which": true, "node": true, "npm": true, "npx": true, "yarn": true, "pnpm": true, "tar": true, "git": true, "ps": true, "kill": true, "gh": true, "touch": true, "open": true}

type lockedShort struct{ tool, name string }

func (a *analysis) nameLocked() {
	a.carried = map[*inventory.Manifest]map[string]Place{}
	a.brought = lockedNames{map[string][]string{}, map[string][]lockedShort{}}
	for name, p := range a.locked {
		for _, b := range p.Bin {
			if b != "" && !systemCommand[b] {
				a.brought.bins[b] = append(a.brought.bins[b], name)
			}
		}
		for _, s := range shortNames(name) {
			a.brought.shorts[s.text] = append(a.brought.shorts[s.text], lockedShort{s.tool, name})
		}
	}
}

// carry notes that the project uses a package of the lock file, for the case
// that it does not list it.
func (a *analysis) carry(ms []*inventory.Manifest, name string, p Place) {
	if name == "" || a.locked[name] == nil || a.own[name] || len(ms) == 0 || a.use(ms, name) != nil {
		return
	}
	if a.carried[ms[0]] == nil {
		a.carried[ms[0]] = map[string]Place{}
	}
	if a.carried[ms[0]][name].File == "" {
		a.carried[ms[0]][name] = p
	}
}

// carriers finds the packages without a use of their own that bring along
// what the project uses, and no package in use does. It reports whether
// there are any.
func (a *analysis) carriers() bool {
	found := false
	brings := map[*inventory.Package]map[string]bool{}
	closure := func(p *inventory.Package) map[string]bool {
		if brings[p] != nil {
			return brings[p]
		}
		names, seen := map[string]bool{}, map[*inventory.Package]bool{p: true}
		for todo := []*inventory.Package{p}; len(todo) > 0; {
			x := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			for _, e := range x.Edges {
				if e.To != nil && !seen[e.To] {
					seen[e.To], names[e.To.Name] = true, true
					todo = append(todo, e.To)
				}
			}
		}
		brings[p] = names
		return names
	}
	for m, list := range a.carried {
		var chain []*inventory.Manifest
		for x := m; x != nil; x = x.Parent {
			chain = append(chain, x)
		}
		for name, at := range list {
			var by []*Use
			used := false
			for _, x := range chain {
				r := a.results[x]
				if r == nil {
					continue
				}
				for _, u := range r.Uses {
					if u.Dep.Package != nil && closure(u.Dep.Package)[name] {
						used = used || u.Verdict == Used
						by = append(by, u)
					}
				}
			}
			if used {
				continue
			}
			for _, u := range by {
				if u.carries == "" || name < u.carries {
					u.carries, u.carriesAt = name, at
				}
				found = true
			}
		}
	}
	return found
}

// settle corrects the packages that only another one needs, once that one
// turned out to be less certain.
func (a *analysis) settle() {
	for changed := true; changed; {
		changed = false
		for _, r := range a.results {
			for _, u := range r.Uses {
				if u.Verdict != ProbablyUnused || u.leaned == "" {
					continue
				}
				if on := r.Uses[u.leaned]; on != nil && slices.Contains([]Verdict{Used, Unclear}, on.Verdict) {
					u.Verdict, u.Reason, u.Args = Unclear, "%s needs it, and PackGO can't tell whether that one is in use", []any{u.leaned}
					changed = true
				}
			}
		}
	}
}
