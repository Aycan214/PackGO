// Which candidate advisories really hold for the Go module versions: OSV's
// evaluation rule with golang.org/x/mod/semver.
// usage: go run ./benchmarks/known/gomatch cands.json out.json
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"

	"golang.org/x/mod/semver"
)

type cand struct {
	Eco       string                `json:"eco"`
	ID        string                `json:"id"`
	Aliases   []string              `json:"aliases"`
	Name      string                `json:"name"`
	Have      []string              `json:"have"`
	Ranges    [][]map[string]string `json:"ranges"`
	Versions  []string              `json:"versions"`
	Severity  string                `json:"severity"`
	Fixed     []string              `json:"fixed"`
	Modified  string                `json:"modified"`
	Published string                `json:"published"`
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var cands []cand
	if err := json.Unmarshal(data, &cands); err != nil {
		panic(err)
	}
	hits := []map[string]any{}
	for _, a := range cands {
		if a.Eco != "Go" {
			continue
		}
		for _, v := range a.Have {
			bad := slices.Contains(a.Versions, v) || slices.Contains(a.Versions, v[1:])
			for _, events := range a.Ranges {
				type ev struct{ kind, v string }
				var evs []ev
				for _, e := range events {
					for k, x := range e {
						if x == "0" {
							x = "0.0.0-0"
						}
						evs = append(evs, ev{k, "v" + x})
					}
				}
				sort.SliceStable(evs, func(i, j int) bool { return semver.Compare(evs[i].v, evs[j].v) < 0 })
				on := false
				for _, e := range evs {
					switch c := semver.Compare(v, e.v); {
					case e.kind == "introduced" && c >= 0:
						on = true
					case e.kind == "fixed" && c >= 0, e.kind == "last_affected" && c > 0:
						on = false
					}
				}
				bad = bad || on
			}
			if bad {
				hits = append(hits, map[string]any{"eco": "Go", "id": a.ID, "aliases": a.Aliases, "name": a.Name, "version": v, "severity": a.Severity, "fixed": a.Fixed, "modified": a.Modified, "published": a.Published})
			}
		}
	}
	out, _ := json.Marshal(hits)
	if err := os.WriteFile(os.Args[2], out, 0o644); err != nil {
		panic(err)
	}
	fmt.Println(len(hits), "Go hits")
}
