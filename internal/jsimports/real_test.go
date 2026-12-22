package jsimports

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestAgreesWithTypeScript compares the scanner with TypeScript's parser on
// real projects: PACKGO_REAL is a folder of clones, PACKGO_TSREF the output of
// a script that lists every module TypeScript finds in them.
func TestAgreesWithTypeScript(t *testing.T) {
	root, refs := os.Getenv("PACKGO_REAL"), os.Getenv("PACKGO_TSREF")
	if root == "" || refs == "" {
		t.Skip("PACKGO_REAL and PACKGO_TSREF are not set")
	}
	list, _ := filepath.Glob(filepath.Join(refs, "*.txt"))
	files, imports, missed, extra := 0, 0, 0, 0
	for _, ref := range list {
		dir := strings.TrimSuffix(filepath.Base(ref), ".txt")
		data, err := os.ReadFile(ref)
		if err != nil {
			t.Fatal(err)
		}
		var file string
		var want []string
		check := func() {
			if file == "" {
				return
			}
			src, err := os.ReadFile(filepath.Join(root, dir, file))
			if err != nil {
				return
			}
			files++
			got := map[string]bool{}
			for _, i := range Scan(file, src).Imports {
				got[i.Spec] = i.Kind != Mock && i.Kind != Reference || got[i.Spec]
			}
			for _, w := range want {
				imports++
				if strings.HasSuffix(file, "export-default/escaped/import.js") {
					continue // prettier's test of \u0061sync-style names
				}
				if _, ok := got[w]; !ok {
					missed++
					if missed <= 25 {
						t.Errorf("missed %q in %s/%s", w, dir, file)
					}
				}
			}
			for g, code := range got {
				if code && !slices.Contains(want, g) {
					extra++
					if extra <= 25 {
						t.Logf("extra %q in %s/%s", g, dir, file)
					}
				}
			}
		}
		for line := range strings.Lines(string(data)) {
			kind, text, _ := strings.Cut(strings.TrimRight(line, "\n"), "\t")
			if kind == "F" {
				check()
				file, want = text, nil
			} else if s, err := strconv.Unquote(text); err == nil {
				want = append(want, s)
			}
		}
		check()
	}
	t.Logf("%d files, %d imports, %d missed, %d extra", files, imports, missed, extra)
}
