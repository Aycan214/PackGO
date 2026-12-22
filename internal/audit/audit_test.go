package audit

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/testnet"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func check(t *testing.T, w *testnet.World, files map[string]string, change func(*Options)) *Result {
	t.Helper()
	o := Options{Target: testnet.Write(t, t.TempDir(), files), Now: now, Client: w.Client(t)}
	if change != nil {
		change(&o)
	}
	res, err := Run(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func describe(f scanner.Finding) string {
	return f.RuleID + " " + f.Severity.String() + " " + string(f.Confidence) + " | " + f.Title + " | " + f.Evidence
}

func all(res *Result) string {
	var out []string
	for _, f := range res.Report.Findings {
		out = append(out, describe(f))
	}
	return strings.Join(out, "\n")
}

type npm = map[string]map[string]testnet.Version

const old = "2020-01-02"

// rules maps each rule to a project that has the problem and to ones that
// only look like it.
func TestRules(t *testing.T) {
	type project struct {
		name  string
		world *testnet.World
		pkg   string            // package.json
		lock  []string          // entries of package-lock.json
		files map[string]string // more files
		opts  func(*Options)
		want  []string // each "rule severity confidence | part of title"
		not   []string // rules that must stay silent
	}
	use := func(names ...string) map[string]string {
		s := ""
		for _, n := range names {
			s += "import '" + n + "'\n"
		}
		return map[string]string{"src/index.js": s, ".npmrc": "min-release-age=3\n"}
	}
	more := func(files map[string]string, name, text string) map[string]string {
		files[name] = text
		return files
	}
	one := func(v testnet.Version) npm { return npm{"left": {"1.0.0": v}} }
	uses := `{"name": "app", "dependencies": {"left": "^1.0.0"}}`
	dev := `{"name": "app", "devDependencies": {"left": "^1.0.0"}}`
	published := func(day string) map[string]testnet.Version {
		return map[string]testnet.Version{
			"1.0.0": {Published: "2026-01-01", Provenance: true}, "1.1.0": {Published: "2026-02-01", Provenance: true}, "1.2.0": {Published: "2026-03-01", Provenance: true},
			"1.3.0": {Published: day},
		}
	}
	for _, c := range []project{
		{name: "clean", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), not: []string{""}},

		// malware
		{name: "malware", world: &testnet.World{NPM: one(testnet.Version{}), Vulns: []testnet.Vuln{{ID: "MAL-2026-1", Package: "left", Summary: "Malicious code in left"}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"malware.known critical confirmed | left@1.0.0"}, not: []string{"vuln."}},
		{name: "version removed", world: &testnet.World{NPM: npm{"left": {"1.0.1": {}}}}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"),
			want: []string{"malware.removed-version high likely | left@1.0.0"}},
		{name: "name unknown", world: &testnet.World{}, pkg: `{"name": "app", "dependencies": {"nosuchthing": "^1.0.0"}}`, files: use("nosuchthing"),
			want: []string{"malware.unknown-name"}},
		{name: "removed in a private registry", world: &testnet.World{}, pkg: uses, lock: []string{"left@1.0.0"},
			files: more(use("left"), ".npmrc", "registry=https://npm.example.com/\n"), not: []string{"malware."}},

		// vulnerabilities
		{name: "vulnerable", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "1.0.1": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Summary: "Bad thing", Fixed: "1.0.1"}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"vuln.known high confirmed | left@1.0.0"}},
		{name: "only for development", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "1.0.1": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Summary: "Bad thing", Fixed: "1.0.1"}}},
			pkg: dev, lock: []string{"left@1.0.0 dev"}, files: use("left"), want: []string{"vuln.known medium confirmed | left@1.0.0"}},
		{name: "only for the build", world: &testnet.World{NPM: npm{"react-scripts": {"1.0.0": {Deps: map[string]string{"left": "^1.0.0"}}}, "left": {"1.0.0": {}, "1.0.1": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Summary: "Bad thing", Fixed: "1.0.1"}}},
			pkg: `{"name": "app", "scripts": {"build": "react-scripts build"}, "dependencies": {"react-scripts": "1.0.0"}}`, lock: []string{"react-scripts@1.0.0", "left@1.0.0"}, files: use("fs"), want: []string{"vuln.known medium confirmed | left@1.0.0"}},
		{name: "attacked", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "1.0.1": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Aliases: []string{"CVE-2026-1"}, KEV: true, Package: "left", Severity: "MODERATE", Summary: "Bad thing", Fixed: "1.0.1"}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"vuln.exploited"}},
		{name: "fixed already", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Fixed: "1.0.0"}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), not: []string{"vuln."}},

		// supply chain
		{name: "fresh", world: &testnet.World{NPM: one(testnet.Version{Published: "2026-12-19"})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"supply.fresh-release medium confirmed"}},
		{name: "two weeks old", world: &testnet.World{NPM: one(testnet.Version{Published: "2026-12-06"})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), not: []string{"supply.fresh-release"}},
		{name: "provenance lost", world: &testnet.World{NPM: npm{"left": published("2026-12-10")}}, pkg: uses, lock: []string{"left@1.3.0"}, files: use("left"), want: []string{"supply.provenance-lost"}},
		{name: "provenance never there", world: &testnet.World{NPM: npm{"left": {"1.0.0": {Published: "2026-01-01"}, "1.1.0": {Published: "2026-02-01"}, "1.2.0": {Published: "2026-03-01"}}}},
			pkg: uses, lock: []string{"left@1.2.0"}, files: use("left"), not: []string{"supply.provenance-lost"}},
		{name: "back-port from another branch", world: &testnet.World{NPM: npm{"left": {"1.0.0": {Published: "2025-01-01"}, "1.0.1": {Published: "2026-04-01"}, "2.0.0": {Published: "2026-01-01", Provenance: true}, "2.1.0": {Published: "2026-02-01", Provenance: true}, "2.2.0": {Published: "2026-03-01", Provenance: true}}}},
			pkg: uses, lock: []string{"left@1.0.1"}, files: use("left"), not: []string{"supply.provenance-lost"}},
		{name: "lookalike", world: &testnet.World{NPM: npm{"expresss": {"1.0.0": {}}}, Downloads: map[string]int{"expresss": 12, "express": 30000000}},
			pkg: `{"name": "app", "dependencies": {"expresss": "^1.0.0"}}`, lock: []string{"expresss@1.0.0"}, files: use("expresss"), want: []string{"supply.similar-name"}},
		{name: "lookalike with many users", world: &testnet.World{NPM: npm{"expresss": {"1.0.0": {}}}, Downloads: map[string]int{"expresss": 120000, "express": 30000000}},
			pkg: `{"name": "app", "dependencies": {"expresss": "^1.0.0"}}`, lock: []string{"expresss@1.0.0"}, files: use("expresss"), not: []string{"supply.similar-name"}},

		// upkeep
		{name: "deprecated", world: &testnet.World{NPM: one(testnet.Version{Deprecated: "use right"})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"),
			want: []string{"upkeep.deprecated medium confirmed | The author gave this package up: left@1.0.0 | use right"}},
		{name: "only the old version is deprecated", world: &testnet.World{NPM: npm{"left": {"1.0.0": {Deprecated: "old"}, "2.0.0": {}}}}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"),
			want: []string{"upkeep.deprecated medium confirmed | The author advises against this version: left@1.0.0"}},
		{name: "abandoned", world: &testnet.World{NPM: one(testnet.Version{Published: old, Repo: "github.com/a/left"}), Repos: map[string]testnet.Repo{"github.com/a/left": {Archived: true}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"upkeep.abandoned low likely | left@1.0.0"}},
		{name: "old but finished", world: &testnet.World{NPM: one(testnet.Version{Published: old, Repo: "github.com/a/left"}), Repos: map[string]testnet.Repo{"github.com/a/left": {Quiet: true}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"upkeep.abandoned info likely | 1 package(s) without a release for more than three years"}},
		{name: "old and looked after", world: &testnet.World{NPM: one(testnet.Version{Published: old, Repo: "github.com/a/left"}), Repos: map[string]testnet.Repo{"github.com/a/left": {}}},
			pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), not: []string{"upkeep."}},
		{name: "behind", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "1.2.0": {}}}}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"upkeep.behind info confirmed"}, not: []string{"upkeep.major"}},
		{name: "major behind", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "2.0.0": {}}}}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"upkeep.major-behind low confirmed | 1 package(s) have a newer major version"}, not: []string{"upkeep.behind"}},

		// hygiene
		{name: "unused", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("fs"), want: []string{"hygiene.unused medium confirmed | left"}},
		{name: "unused, for development", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: dev, lock: []string{"left@1.0.0 dev"}, files: use("fs"), want: []string{"hygiene.unused-dev low confirmed | left"}},
		{name: "used through its command", world: &testnet.World{NPM: one(testnet.Version{Bin: []string{"do-left"}})}, pkg: `{"name": "app", "scripts": {"x": "do-left"}, "devDependencies": {"left": "^1.0.0"}}`,
			lock: []string{"left@1.0.0 dev"}, files: use("fs"), not: []string{"hygiene."}},
		{name: "used by a CI job", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: dev, lock: []string{"left@1.0.0 dev"}, files: more(use("fs"), ".github/workflows/x.yml", "jobs:\n  a:\n    steps:\n      - run: npx left publish\n"), not: []string{"hygiene."}},
		{name: "kept on purpose", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("fs"), opts: func(o *Options) { o.Keep = []string{"le*"} }, not: []string{"hygiene."}},
		{name: "missing", world: &testnet.World{NPM: npm{"left": {"1.0.0": {Deps: map[string]string{"right": "^2.0.0"}}}, "right": {"2.0.0": {}}}}, pkg: uses, lock: []string{"left@1.0.0", "right@2.0.0"}, files: use("left", "right"),
			want: []string{"hygiene.missing medium likely | right"}},
		{name: "development package in production", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: `{"name": "app", "scripts": {"start": "node src/index.js"}, "devDependencies": {"left": "^1.0.0"}}`,
			lock: []string{"left@1.0.0 dev"}, files: use("left"), want: []string{"hygiene.dev-in-production medium likely | left"}},
		{name: "development package in an example", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: `{"name": "app", "version": "1.0.0", "devDependencies": {"left": "^1.0.0"}}`,
			lock: []string{"left@1.0.0 dev"}, files: map[string]string{"src/index.js": "", "examples/a.js": "import 'left'", ".npmrc": "min-release-age=3"}, not: []string{"hygiene."}},
		{name: "only in tests", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: uses, lock: []string{"left@1.0.0"}, files: map[string]string{"src/index.js": "", "test/a.test.js": "import 'left'"}, want: []string{"hygiene.only-in-tests low likely | left"}},

		// lock files
		{name: "no lock file, a hole in what it would install", world: &testnet.World{NPM: npm{"left": {"1.0.0": {Deps: map[string]string{"right": "~2.0.0"}}, "2.0.0": {}}, "right": {"2.0.0": {}, "2.0.3": {}, "2.1.0": {}}},
			Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "right", Severity: "HIGH", Fixed: "2.0.9"}}}, pkg: uses, files: use("left"), want: []string{"vuln.known high likely | right@2.0.3", "lockfile.missing"}},
		{name: "no lock file, an exact version", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "1.1.0": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Fixed: "1.1.0"}}},
			pkg: `{"name": "app", "private": true, "dependencies": {"left": "1.0.0"}}`, files: use("left"), want: []string{"vuln.known high confirmed | left@1.0.0"}},
		{name: "no lock file, but an installation", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "1.1.0": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Fixed: "1.1.0"}}}, pkg: uses,
			files: more(use("left"), "node_modules/.package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/left": {"version": "1.0.0"}}}`), want: []string{"vuln.known high confirmed | left@1.0.0", "lockfile.missing"}},
		{name: "a part without a lock file has the same version", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}}, "right": {"1.0.0": {Deps: map[string]string{"left": "^1.0.0"}}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Fixed: "1.1.0"}}}, pkg: `{"name": "app", "dependencies": {"right": "^1.0.0"}}`, lock: []string{"right@1.0.0", "left@1.0.0"},
			files: more(use("right"), "docs/package.json", `{"name": "docs", "private": true, "dependencies": {"left": "^1.0.0"}}`), want: []string{"vuln.known high confirmed | left@1.0.0", "lockfile.missing"}},
		{name: "no lock file", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: `{"name": "app", "private": true, "dependencies": {"left": "^1.0.0"}}`, files: use("left"), want: []string{"lockfile.missing medium confirmed"}},
		{name: "out of sync", world: &testnet.World{NPM: npm{"left": {"1.0.0": {}, "2.0.0": {}}}}, pkg: `{"name": "app", "dependencies": {"left": "^2.0.0"}}`, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"lockfile.out-of-sync medium confirmed"}},
		{name: "other content", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"),
			opts: func(o *Options) { o.Client = other(t) }, want: []string{"supply.integrity-mismatch critical confirmed"}},
		{name: "any version", world: &testnet.World{NPM: one(testnet.Version{})}, pkg: `{"name": "app", "dependencies": {"left": "*"}}`, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"lockfile.loose-range low confirmed"}},
		{name: "any version of types", world: &testnet.World{NPM: npm{"@types/left": {"1.0.0": {}}}}, pkg: `{"name": "app", "devDependencies": {"@types/left": "*"}}`, lock: []string{"@types/left@1.0.0 dev"}, files: use("fs"), not: []string{"lockfile."}},

		// licenses
		{name: "strong copyleft", world: &testnet.World{NPM: one(testnet.Version{License: "AGPL-3.0-only"})}, pkg: `{"name": "app", "license": "MIT", "dependencies": {"left": "^1.0.0"}}`, lock: []string{"left@1.0.0"}, files: use("left"), want: []string{"license.restrictive medium likely"}},
		{name: "a choice of licenses", world: &testnet.World{NPM: one(testnet.Version{License: "(MIT OR GPL-3.0-only)"})}, pkg: `{"name": "app", "license": "MIT", "dependencies": {"left": "^1.0.0"}}`, lock: []string{"left@1.0.0"}, files: use("left"), not: []string{"license."}},
		{name: "copyleft in a tool", world: &testnet.World{NPM: one(testnet.Version{License: "GPL-3.0-only"})}, pkg: `{"name": "app", "license": "MIT", "devDependencies": {"left": "^1.0.0"}}`, lock: []string{"left@1.0.0 dev"}, files: use("fs"), not: []string{"license."}},
		{name: "denied", world: &testnet.World{NPM: one(testnet.Version{License: "ISC"})}, pkg: uses, lock: []string{"left@1.0.0"}, files: use("left"), opts: func(o *Options) { o.Deny = []string{"ISC"} }, want: []string{"license.not-allowed high confirmed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := c.files
			files["package.json"] = c.pkg
			if len(c.lock) > 0 {
				files["package-lock.json"] = c.world.Lock(c.pkg, c.lock...)
				if strings.Contains(files[".npmrc"], "npm.example.com") {
					files["package-lock.json"] = strings.ReplaceAll(files["package-lock.json"], "registry.npmjs.org", "npm.example.com")
				}
				if c.name == "out of sync" {
					files["package-lock.json"] = c.world.Lock(uses, c.lock...)
				}
			}
			res := check(t, c.world, files, c.opts)
			for _, w := range c.want {
				head, rest, _ := strings.Cut(w, " | ")
				if !slices.ContainsFunc(res.Report.Findings, func(f scanner.Finding) bool {
					s := describe(f)
					return strings.HasPrefix(s, head) && strings.Contains(s, rest)
				}) {
					t.Errorf("no finding %q in\n%s", w, all(res))
				}
			}
			for _, n := range c.not {
				for _, f := range res.Report.Findings {
					if strings.HasPrefix(f.RuleID, n) && !f.NeedsReview() {
						t.Errorf("false alarm: %s", describe(f))
					}
				}
			}
			for _, s := range res.Report.Checks {
				if len(c.lock) > 0 && s.Status == scanner.StatusSkipped || s.Status == scanner.StatusError {
					t.Errorf("check %s could not run: %s", s.Category, s.Note+s.Error)
				}
			}
		})
	}
}

// other is a registry with different content under the same versions.
func other(t *testing.T) *httpx.Client {
	w := &testnet.World{NPM: npm{"left": {"1.0.0": {Integrity: "sha512-other"}}}}
	return w.Client(t)
}
