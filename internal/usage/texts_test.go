package usage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Aycan214/packgo/internal/project"
)

// What was read ahead isn't read from the disk again, and what was not is.
func TestReadAhead(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"package.json": "{}", "a.js": "import 'a'", "b.png": "picture", "late.js": "import 'b'"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, tree, err := project.Load(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	x := NewTexts(tree)
	x.ReadAhead(t.Context())
	if err := os.WriteFile(filepath.Join(dir, "a.js"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := x.read("a.js"); err != nil || string(data) != "import 'a'" {
		t.Errorf("%q, %v", data, err)
	}
	if _, ok := x.files.Load("b.png"); ok {
		t.Error("a picture was read as well")
	}
	if _, err := x.read("none.js"); err == nil {
		t.Error("no error for a file that isn't there")
	}

	full := NewTexts(tree)
	full.kept.Store(maxKept)
	for range 2 {
		if data, err := full.read("late.js"); err != nil || string(data) != "import 'b'" {
			t.Errorf("without room to keep it: %q, %v", data, err)
		}
	}

	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	none := NewTexts(tree)
	none.ReadAhead(stopped)
	if data, err := none.read("late.js"); err != nil || string(data) != "import 'b'" {
		t.Errorf("after a stop: %q, %v", data, err)
	}
}
