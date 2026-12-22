package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReal prints the findings of real projects, for reading. PACKGO_REAL
// names a folder of clones, PACKGO_ONLY one of them.
func TestReal(t *testing.T) {
	root := os.Getenv("PACKGO_REAL")
	if root == "" {
		t.Skip("PACKGO_REAL is not set")
	}
	dirs, _ := os.ReadDir(root)
	for _, d := range dirs {
		if o := os.Getenv("PACKGO_ONLY"); o != "" && o != d.Name() {
			continue
		}
		start := time.Now()
		res, err := Run(t.Context(), Options{Target: filepath.Join(root, d.Name())})
		if err != nil {
			t.Error(err)
			continue
		}
		rep := res.Report
		fmt.Printf("=== %s: %.1fs, %d packages, %d direct, %d findings, %d steps\n", d.Name(), time.Since(start).Seconds(), rep.Coverage.Packages, rep.Coverage.Direct, len(rep.Findings), len(rep.Plan))
		for _, c := range rep.Checks {
			fmt.Printf("  [%s] %s %d %s %s\n", c.Status, c.ID, c.Findings, c.Note, c.Error)
		}
		for _, f := range rep.Findings {
			fmt.Printf("  %-8s %-9s %-24s %s | %s | %s\n", f.Severity, f.Confidence, f.RuleID, f.Location(), f.Title, f.Evidence)
		}
		for _, s := range rep.Plan {
			fmt.Printf("  STEP %s %s %s->%s (%s) closes %d: %s | %s\n", s.Action, s.Package, s.From, s.To, s.Jump, len(s.Fixes), s.Command, s.Why)
		}
		for _, s := range rep.Sources {
			fmt.Printf("  SOURCE %+v\n", s)
		}
	}
}
