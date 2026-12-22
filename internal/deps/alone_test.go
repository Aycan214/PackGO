package deps

import (
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
)

// Alone has to say what Brings says for each dependency, also with circles and
// with several packages of the project that need the same.
func TestAloneIsBrings(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	some := 0
	for range 400 {
		p := &inventory.Project{}
		pkgs := make([]*inventory.Package, 1+r.IntN(30))
		for i := range pkgs {
			pkgs[i] = &inventory.Package{Ecosystem: inventory.NPM, Name: "p" + strconv.Itoa(i), Version: "1.0.0"}
		}
		for range r.IntN(2 * len(pkgs)) {
			from := pkgs[r.IntN(len(pkgs))]
			from.Edges = append(from.Edges, inventory.Edge{To: pkgs[r.IntN(len(pkgs))]})
		}
		pkgs[0].Edges = append(pkgs[0].Edges, inventory.Edge{})
		for range 1 + r.IntN(3) {
			m := &inventory.Manifest{Ecosystem: inventory.NPM}
			for range r.IntN(6) {
				d := &inventory.Dependency{Package: pkgs[r.IntN(len(pkgs))]}
				if r.IntN(8) == 0 {
					d.Package = nil
				}
				m.Deps = append(m.Deps, d)
			}
			p.Manifests = append(p.Manifests, m)
		}
		g := New(p)
		alone := g.Alone(p)
		for _, m := range p.Manifests {
			for _, d := range m.Deps {
				want := len(g.Brings(p, map[*inventory.Dependency]bool{d: true}))
				if alone[d] != want {
					t.Fatalf("%d packages leave, not %d", want, alone[d])
				}
				if want > 1 {
					some++
				}
			}
		}
	}
	if some < 100 {
		t.Errorf("only %d dependencies bring something along", some)
	}
}
