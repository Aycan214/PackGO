package project

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReal reads real projects when PACKGO_REAL names a folder of clones.
func TestReal(t *testing.T) {
	root := os.Getenv("PACKGO_REAL")
	if root == "" {
		t.Skip("PACKGO_REAL is not set")
	}
	dirs, _ := os.ReadDir(root)
	for _, d := range dirs {
		start := time.Now()
		p, tree, err := Load(t.Context(), filepath.Join(root, d.Name()))
		if err != nil {
			t.Errorf("%s: %v", d.Name(), err)
			continue
		}
		deps, unlocked := 0, 0
		for _, m := range p.Manifests {
			if m.Problem != "" {
				t.Errorf("%s/%s: %s", d.Name(), m.Path, m.Problem)
			}
			for _, x := range m.Deps {
				deps++
				if x.Package == nil && x.Source == "registry" && x.Group != "peerDependencies" && m.Lock != nil {
					unlocked++
					if unlocked < 4 {
						t.Logf("   %s: %s %s is not in %s", m.Path, x.Name, x.Range, m.Lock.Path)
					}
				}
			}
		}
		missing, edges := 0, 0
		for _, l := range p.Locks {
			if l.Problem != "" {
				t.Errorf("%s/%s: %s", d.Name(), l.Path, l.Problem)
			}
			for _, x := range l.Packages {
				for _, e := range x.Edges {
					edges++
					if e.To == nil && !e.Optional {
						missing++
						if missing < 3 {
							t.Logf("   %s needs %s %s", x.ID(), e.Name, e.Range)
						}
					}
				}
			}
		}
		t.Logf("%-32s %6d files %3d manifests %3d skipped %2d locks %5d packages %5d deps %3d unlocked %6d edges %3d missing  %v", d.Name(), len(tree.Files), len(p.Manifests), len(p.Skipped), len(p.Locks), len(p.Packages("")), deps, unlocked, edges, missing, time.Since(start).Round(time.Millisecond))
	}
}
