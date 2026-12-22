package facts

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/project"
)

// TestWorkOutReal compares the versions worked out with those npm chooses.
// PACKGO_WORKOUT names a folder of projects, each with "with" (the lock file
// npm has just written) and "without" next to each other.
func TestWorkOutReal(t *testing.T) {
	root := os.Getenv("PACKGO_WORKOUT")
	if root == "" {
		t.Skip("PACKGO_WORKOUT is not set")
	}
	list, _ := filepath.Glob(filepath.Join(root, "*", "with", "package-lock.json"))
	for _, l := range list {
		dir := filepath.Dir(filepath.Dir(l))
		ids := func(sub string) map[string]bool {
			p, _, err := project.Load(t.Context(), filepath.Join(dir, sub))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := WorkOut(t.Context(), httpx.New(httpx.Options{}), p, nil); err != nil {
				t.Fatal(dir, err)
			}
			out := map[string]bool{}
			for _, pkg := range p.Packages("") {
				if pkg.Version != "" && pkg.Resolved != "" {
					out[pkg.ID()] = true
				}
			}
			return out
		}
		npm, ours := ids("with"), ids("without")
		var missing, extra []string
		for id := range npm {
			if !ours[id] {
				missing = append(missing, id)
			}
		}
		for id := range ours {
			if !npm[id] {
				extra = append(extra, id)
			}
		}
		slices.Sort(missing)
		slices.Sort(extra)
		t.Logf("%s: npm %d, worked out %d, missing %d %v, extra %d %v", filepath.Base(dir), len(npm), len(ours), len(missing), missing[:min(12, len(missing))], len(extra), extra[:min(12, len(extra))])
	}
}
