package advisory

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
)

// TestAffectsLikeOSV compares PackGO's own answer with OSV's, for every
// version that a record names. PACKGO_OSV is a list such as "npm:axios,Go:stdlib".
func TestAffectsLikeOSV(t *testing.T) {
	if os.Getenv("PACKGO_OSV") == "" {
		t.Skip("PACKGO_OSV is not set")
	}
	ctx := context.Background()
	c := &Client{H: httpx.New(httpx.Options{})}
	total, wrong := 0, 0
	for _, x := range strings.Split(os.Getenv("PACKGO_OSV"), ",") {
		eco, name, _ := strings.Cut(x, ":")
		k := pkgKey{inventory.NPM, name}
		if eco == "Go" {
			k.eco = inventory.Go
		}
		all, err := c.all(ctx, k, "")
		if err != nil {
			t.Errorf("%s: %v", x, err)
			continue
		}
		var versions []string
		for _, r := range all {
			for _, a := range r.Affected {
				versions = append(versions, a.Versions[:min(len(a.Versions), 40)]...)
				for _, rg := range a.Ranges {
					for _, e := range rg.Events {
						versions = append(versions, e.Introduced, e.Fixed, e.LastAffected)
					}
				}
			}
		}
		slices.Sort(versions)
		var qs []Query
		for _, v := range slices.Compact(versions) {
			if v == "" || v == "0" || strings.Count(v, ".") < 2 {
				continue
			}
			if k.eco == inventory.Go && name != "stdlib" {
				v = "v" + v
			}
			qs = append(qs, Query{k.eco, name, v})
		}
		for part := range slices.Chunk(qs, chunk) {
			hits := make([][]modified, len(part))
			if err := c.ids(ctx, part, hits); err != nil {
				t.Fatal(err)
			}
			for i, q := range part {
				var want, got []string
				for _, h := range hits[i] {
					want = append(want, h.ID)
				}
				for _, r := range all {
					if affects(q, r) {
						got = append(got, r.ID)
					}
				}
				slices.Sort(want)
				slices.Sort(got)
				if total++; !slices.Equal(slices.Compact(want), slices.Compact(got)) {
					if wrong++; wrong < 20 {
						for _, id := range want {
							if !slices.Contains(got, id) {
								t.Errorf("%s: OSV alone says %s", q, id)
							}
						}
						for _, id := range got {
							if !slices.Contains(want, id) {
								t.Errorf("%s: PackGO alone says %s", q, id)
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d versions, %d with a different answer", total, wrong)
}
