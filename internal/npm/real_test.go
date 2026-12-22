package npm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
)

// TestReadReal reads the lock files below PACKGO_LOCKS, a folder with one
// folder per project, and writes what it found to PACKGO_LOCKS_OUT, to
// compare it with what other tools read.
func TestReadReal(t *testing.T) {
	root := os.Getenv("PACKGO_LOCKS")
	if root == "" {
		t.Skip("PACKGO_LOCKS is not set")
	}
	out := map[string]any{}
	for _, name := range LockNames {
		list, _ := filepath.Glob(filepath.Join(root, "*", name))
		for _, f := range list {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			l := ParseLock(data, name, nil)
			var ids []string
			open := 0
			for _, p := range l.Packages {
				if p.Source == inventory.FromRegistry {
					ids = append(ids, p.ID())
				}
				for _, e := range p.Edges {
					if e.To == nil && !e.Optional {
						open++
					}
				}
			}
			rel, _ := filepath.Rel(root, f)
			out[filepath.ToSlash(rel)] = map[string]any{"problem": l.Problem, "format": l.Format, "packages": ids, "all": len(l.Packages), "open": open}
			if l.Problem != "" {
				t.Errorf("%s: %s", rel, l.Problem)
			}
		}
	}
	data, _ := json.Marshal(out)
	if f := os.Getenv("PACKGO_LOCKS_OUT"); f != "" {
		if err := os.WriteFile(f, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
