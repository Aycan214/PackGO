package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/testnet"
)

// A vulnerable package counts for less when it is not part of what runs. Each
// case stands next to the same package where it does run.
func TestVulnerablePackageThatNeverRuns(t *testing.T) {
	deps := func(names ...string) map[string]testnet.Version {
		d := map[string]string{}
		for _, n := range names {
			d[n] = "^1.0.0"
		}
		return map[string]testnet.Version{"1.0.0": {Deps: d}}
	}
	world := func() *testnet.World {
		return &testnet.World{
			NPM: npm{
				"axios": deps("follow-redirects"), "firebase": deps("websocket-driver"), "expo": deps("@expo/cli", "url-parts"), "@expo/cli": deps("node-forge", "ws"), "url-parts": deps(),
				"sanitize-html": deps("postcss"), "postcss": deps("ws"), "vite": deps(), "express": deps(), "follow-redirects": deps(), "websocket-driver": deps(), "node-forge": deps(), "ws": deps(),
			},
			Vulns: []testnet.Vuln{
				{ID: "GHSA-1", Package: "follow-redirects", Severity: "HIGH", Summary: "a"},
				{ID: "GHSA-2", Package: "websocket-driver", Severity: "CRITICAL", Summary: "b"},
				{ID: "GHSA-3", Package: "node-forge", Severity: "HIGH", Summary: "c"},
				{ID: "GHSA-4", Package: "ws", Severity: "HIGH", Summary: "d"},
			},
		}
	}
	for name, c := range map[string]struct {
		deps, dev, code string
		lock            []string
		want            []string
	}{
		"browser app":        {`"axios": "1.0.0"`, `"vite": "1.0.0"`, "import 'axios'", []string{"axios@1.0.0", "vite@1.0.0", "follow-redirects@1.0.0"}, []string{"follow-redirects low"}},
		"server":             {`"axios": "1.0.0", "express": "1.0.0"`, `"vite": "1.0.0"`, "import 'axios'; import 'express'", []string{"axios@1.0.0", "express@1.0.0", "vite@1.0.0", "follow-redirects@1.0.0"}, []string{"follow-redirects high"}},
		"no bundler":         {`"axios": "1.0.0"`, ``, "import 'axios'", []string{"axios@1.0.0", "follow-redirects@1.0.0"}, []string{"follow-redirects high"}},
		"also used directly": {`"axios": "1.0.0", "follow-redirects": "1.0.0"`, `"vite": "1.0.0"`, "import 'axios'; import 'follow-redirects'", []string{"axios@1.0.0", "vite@1.0.0", "follow-redirects@1.0.0"}, []string{"follow-redirects high"}},
		"unused parent":      {`"firebase": "1.0.0"`, ``, "let x", []string{"firebase@1.0.0", "websocket-driver@1.0.0"}, []string{"websocket-driver high"}},
		"used parent":        {`"firebase": "1.0.0"`, ``, "import 'firebase'", []string{"firebase@1.0.0", "websocket-driver@1.0.0"}, []string{"websocket-driver critical"}},
		"tools of an app":    {`"expo": "1.0.0"`, ``, "import 'expo'", []string{"expo@1.0.0", "@expo/cli@1.0.0", "url-parts@1.0.0", "node-forge@1.0.0", "ws@1.0.0"}, []string{"node-forge medium", "ws medium"}},
		"tool at run time":   {`"sanitize-html": "1.0.0"`, ``, "import 'sanitize-html'", []string{"sanitize-html@1.0.0", "postcss@1.0.0", "ws@1.0.0"}, []string{"ws high"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := world()
			pkg := `{"name": "app", "private": true, "dependencies": {` + c.deps + `}, "devDependencies": {` + c.dev + `}}`
			res := check(t, w, map[string]string{
				"package.json":      pkg,
				"package-lock.json": w.Lock(pkg, c.lock...),
				"src/index.js":      c.code,
			}, nil)
			var got []string
			for _, f := range res.Report.Findings {
				if strings.HasPrefix(f.RuleID, "vuln.") {
					got = append(got, f.Package.Name+" "+f.Severity.String())
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
