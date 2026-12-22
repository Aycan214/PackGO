package usage

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/project"
)

// TestReal prints what the analysis says about real projects, when
// PACKGO_REAL names a folder of clones.
func TestReal(t *testing.T) {
	root := os.Getenv("PACKGO_REAL")
	if root == "" {
		t.Skip("PACKGO_REAL is not set")
	}
	dirs, _ := os.ReadDir(root)
	for _, d := range dirs {
		if only := os.Getenv("PACKGO_ONLY"); only != "" && only != d.Name() {
			continue
		}
		p, tree, err := project.Load(t.Context(), filepath.Join(root, d.Name()))
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		res, err := AnalyzeNPM(t.Context(), p, tree, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		count := [4]int{}
		missing, unsure := 0, 0
		for m, r := range res {
			if os.Getenv("PACKGO_WHY") != "" {
				t.Logf("%s leans computed %v gone %v published %v", m.Path, r.Computed, r.Gone, m.NPM.PublishesCode)
			}
			for name, u := range r.Uses {
				if why := os.Getenv("PACKGO_WHY"); why != "" && strings.Contains(" "+why+" ", " "+name+" ") {
					t.Logf("%s %s: verdict %d code %v types %v tests %v other %v (%s) leans %q on %q mentions %v idle %v because "+u.Reason, append([]any{m.Path, name, u.Verdict, u.Code, u.Types, u.Tests, u.Other, u.Why, u.Leans, u.on, u.Mentions, u.Idle}, u.Args...)...)
				}
				count[u.Verdict]++
				switch u.Verdict {
				case Unused:
					out = append(out, fmt.Sprintf("   UNUSED %s: %s (%s)", m.Path, name, u.Dep.Group))
				case ProbablyUnused:
					out = append(out, fmt.Sprintf("   probably %s: %s (%s) "+u.Reason, append([]any{m.Path, name, u.Dep.Group}, u.Args...)...))
				}
			}
			for _, x := range r.Missing {
				if x.Unsure == "" {
					missing++
					out = append(out, fmt.Sprintf("   MISSING %s: %s in %s:%d", m.Path, x.Name, x.Places[0].File, x.Places[0].Line))
				} else {
					unsure++
				}
			}
		}
		if len(res) == 0 {
			continue
		}
		slices.Sort(out)
		t.Logf("%s: used %d, unused %d, probably %d, unclear %d; missing %d, unsure %d; %v\n%s", d.Name(), count[0], count[1], count[2], count[3], missing, unsure, time.Since(start).Round(time.Millisecond), strings.Join(out[:min(len(out), 40)], "\n"))
	}
	_ = inventory.NPM
}
