package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/testnet"
)

func has(res *Result, text string) bool {
	return slices.ContainsFunc(res.Report.Findings, func(f scanner.Finding) bool { return strings.Contains(describe(f), text) })
}

func TestGoModules(t *testing.T) {
	w := &testnet.World{
		Go: map[string]map[string]testnet.GoVersion{
			"example.com/bad":   {"v1.0.0": {}, "v1.1.0": {}},
			"example.com/taken": {"v1.0.0": {}, "v1.0.1": {Mod: "module example.com/taken\n\n// broken on Windows\nretract v1.0.0\n"}},
			"example.com/idle":  {"v1.0.0": {}},
			"example.com/gone":  {"v1.0.0": {}, "v1.0.1": {Mod: "// Deprecated: use example.com/new instead.\nmodule example.com/gone\n"}},
			"example.com/two":   {"v1.0.0": {}},
			"example.com/fork":  {"v1.0.0": {}},
		},
		Vulns: []testnet.Vuln{
			{ID: "GO-2026-1", Go: true, Package: "example.com/bad", Fixed: "1.1.0", Summary: "Bad thing", Aliases: []string{"CVE-2026-1"}},
			{ID: "GO-2026-2", Go: true, Package: "stdlib", Introduced: "1.26.0", Fixed: "1.26.3", Summary: "Slow parsing", Severity: "HIGH"},
		},
	}
	files := map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.26.0\n\nrequire (\n\texample.com/bad v1.0.0\n\texample.com/taken v1.0.0\n\texample.com/idle v1.0.0\n\texample.com/gone v1.0.0\n\texample.com/two v1.0.0 // indirect\n)\n\nreplace example.com/two => example.com/fork v1.0.0\n",
		"go.sum":  "example.com/bad v1.0.0 h1:a=\n",
		"main.go": "package main\n\nimport (\n\t_ \"example.com/bad\"\n\t_ \"example.com/taken\"\n\t_ \"example.com/gone/x\"\n)\n\nfunc main() {}\n",
	}
	res := check(t, w, files, nil)
	for _, want := range []string{
		"vuln.known ", "example.com/bad", "upkeep.retracted medium confirmed", "broken on Windows", "upkeep.deprecated medium confirmed", "use example.com/new",
		"hygiene.unused medium confirmed | Unused package: example.com/idle", "supply.replaced-module",
		"vuln.go-version info review", // go.mod only names the oldest version allowed
	} {
		if !has(res, want) {
			t.Errorf("no %q in\n%s", want, all(res))
		}
	}
	files["Dockerfile"] = "FROM golang:1.26.0-alpine\n"
	if res := check(t, w, files, nil); !has(res, "vuln.go-version medium likely") && !has(res, "vuln.go-version high likely") {
		t.Errorf("a Dockerfile proves the Go version:\n%s", all(res))
	}
	files["Dockerfile"] = "FROM golang:1.26.3\n"
	if res := check(t, w, files, nil); has(res, "vuln.go-version") {
		t.Errorf("the build uses a fixed Go version:\n%s", all(res))
	}
}

// Every module gets the vulnerabilities of its Go release, also if others are
// built with the same one.
func TestSameGoTwice(t *testing.T) {
	w := &testnet.World{Vulns: []testnet.Vuln{{ID: "GO-2026-2", Go: true, Package: "stdlib", Introduced: "1.26.0", Fixed: "1.26.3", Summary: "Slow parsing", Severity: "HIGH"}}}
	res := check(t, w, map[string]string{
		"go.mod":       "module example.com/app\n\ngo 1.26.0\n",
		"main.go":      "package main\n\nfunc main() {}\n",
		"tool/go.mod":  "module example.com/app/tool\n\ngo 1.26.0\n",
		"tool/main.go": "package main\n\nfunc main() {}\n",
	}, nil)
	n := 0
	for _, f := range res.Report.Findings {
		if f.RuleID == "vuln.go-version" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d of 2 modules have the vulnerability:\n%s", n, all(res))
	}
}

// A go.mod in a hidden folder is found, so its Go files have to be read too.
func TestGoModuleInHiddenFolder(t *testing.T) {
	w := &testnet.World{Go: map[string]map[string]testnet.GoVersion{"example.com/a": {"v1.0.0": {}}}}
	res := check(t, w, map[string]string{
		"go.mod":              "module example.com/app\n\ngo 1.26.0\n",
		".github/tool/go.mod": "module example.com/tool\n\ngo 1.26.0\n\nrequire example.com/a v1.0.0\n",
		".github/tool/x.go":   "package main\n\nimport _ \"example.com/a\"\n",
	}, nil)
	if has(res, "hygiene.") {
		t.Errorf("false alarm:\n%s", all(res))
	}
}

// Names that are not public must not leave the computer, whatever else
// happens.
func TestPrivateNamesStay(t *testing.T) {
	t.Setenv("GOPRIVATE", "git.secret.example/*")
	// Two vulnerable packages, so that the plan looks for ways out: one that
	// the project declares, one that only a private package brings along.
	w := &testnet.World{NPM: npm{"left": {"1.0.0": {}, "2.0.0": {}}, "right": {"1.0.0": {}, "2.0.0": {}}, "@secret-corp/ui": {"1.0.0": {Deps: map[string]string{"right": "^1.0.0"}}}},
		Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "HIGH", Fixed: "2.0.0"}, {ID: "GHSA-2", Package: "right", Severity: "HIGH", Fixed: "2.0.0"}}}
	pkg := `{"name": "@secret-corp/app", "private": true, "workspaces": ["packages/*"], "dependencies": {"left": "^1.0.0", "@secret-corp/ui": "^1.0.0", "secret-listed": "1.0.0", "secret-git": "git+ssh://git@git.secret.example/x.git", "@secret-reg/a": "1.0.0", "secret-tarball": "https://secret.example/a.tgz"}}`
	files := map[string]string{
		"package.json":                 pkg,
		".npmrc":                       "@secret-reg:registry=https://npm.secret.example/\n//npm.secret.example/:_authToken=secret-token\n",
		"packages/one/package.json":    `{"name": "secret-member", "private": true, "dependencies": {"secret-member-two": "*"}}`,
		"packages/two/package.json":    `{"name": "secret-member-two", "private": true}`,
		"index.js":                     "import 'left'\nimport '@secret-corp/ui'\n",
		"packages/one/secret-index.js": "import 'secret-import'\nimport '@secret-corp/deep/x'\n",
		"go.mod":                       "module git.secret.example/app\n\ngo 1.26.0\n\nrequire git.secret.example/lib v1.0.0\n",
		"main.go":                      "package main\n\nimport _ \"git.secret.example/lib\"\nimport _ \"git.secret.example/undeclared\"\n",
	}
	lock := w.Lock(pkg, "left@1.0.0", "right@1.0.0", "@secret-corp/ui@1.0.0", "secret-listed@1.0.0", "@secret-reg/a@1.0.0")
	lock = strings.ReplaceAll(lock, "https://registry.npmjs.org/@secret-reg", "https://npm.secret.example/@secret-reg")
	lock = strings.ReplaceAll(lock, "https://registry.npmjs.org/@secret-corp", "https://npm.secret.example/@secret-corp")
	files["package-lock.json"] = lock
	for name, change := range map[string]func(map[string]string){
		"lock file":         func(map[string]string) {},
		"without lock file": func(f map[string]string) { delete(f, "package-lock.json") },
		"unreadable lock":   func(f map[string]string) { f["package-lock.json"] = "{" },
	} {
		t.Run(name, func(t *testing.T) {
			f := map[string]string{}
			for k, v := range files {
				f[k] = v
			}
			change(f)
			w.Asked = nil
			res := check(t, w, f, func(o *Options) { o.Private = []string{"secret-listed"} })
			for _, q := range w.Leaked("secret") {
				t.Errorf("sent out: %.300s", q)
			}
			if name == "lock file" && len(w.Leaked("left")) == 0 {
				t.Error("public packages were not looked up")
			}
			if len(res.Report.Findings) == 0 {
				t.Error("nothing found")
			}
			if name == "lock file" && !slices.ContainsFunc(res.Report.Plan, func(s scanner.Step) bool { return strings.Contains(s.Command, "left@") }) {
				t.Errorf("no way out for left: %+v", res.Report.Plan)
			}
		})
	}
}

// A lock file that can't be read makes the checks fail that need it.
func TestUnreadableLock(t *testing.T) {
	pkg := `{"name": "app", "dependencies": {"left": "^1.0.0"}}`
	w := &testnet.World{NPM: npm{"left": {"1.0.0": {}}}}
	res := check(t, w, map[string]string{"package.json": pkg, "package-lock.json": "{", "a.js": "import 'left'"}, nil)
	for _, c := range res.Report.Checks {
		needs := c.Category != scanner.CategoryHygiene && c.Category != scanner.CategoryLockfile
		if needs != (c.Status == scanner.StatusError) || needs && (c.Error == "" || c.Note == "") {
			t.Errorf("%s: %s %q %q", c.Category, c.Status, c.Error, c.Note)
		}
	}
}

// What package.json asks for and the lock file doesn't have would be installed
// all the same, so it is checked in the version that an install brings.
func TestLockLacksPackages(t *testing.T) {
	pkg := `{"name": "app", "dependencies": {"left": "^1.0.0", "new": "^1.0.0", "own": "*", "@corp/secret": "^1.0.0"}}`
	w := &testnet.World{NPM: npm{
		"left":  {"1.0.0": {}, "1.1.0": {}},
		"new":   {"1.0.0": {}, "1.2.0": {Deps: map[string]string{"left": "^1.0.0", "below": "^1.0.0"}}, "2.0.0": {}},
		"below": {"1.0.0": {}},
	}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "new", Severity: "HIGH", Fixed: "2.0.0"}, {ID: "GHSA-2", Package: "below", Severity: "LOW"}}}
	files := map[string]string{"package.json": pkg, "package-lock.json": w.Lock(`{"name": "app", "dependencies": {"left": "^1.0.0"}}`, "left@1.0.0"), "a.js": "import 'left'; import 'new'"}
	private := func(o *Options) { o.Private = []string{"@corp/*"} }
	res := check(t, w, files, private)
	for _, want := range []string{"vuln.known high likely | Known vulnerability: new@1.2.0", "below@1.0.0", "lockfile.out-of-sync medium", "upkeep.major-behind"} {
		if !has(res, want) {
			t.Errorf("no %q in\n%s", want, all(res))
		}
	}
	if has(res, "left@1.1.0") {
		t.Errorf("the lock file has a version of left that fits:\n%s", all(res))
	}
	if n := strings.Join(res.Report.Notes, "\n"); !strings.Contains(n, "new") || !strings.Contains(n, "package-lock.json") {
		t.Errorf("notes: %s", n)
	}
	if s := step(res, "upgrade", "new"); s == nil || s.To != "2.0.0" || !strings.Contains(s.Command, "npm install new@") {
		t.Errorf("plan:\n%s", steps(res))
	}
	if l := res.Report.Coverage.Lockfiles; len(l) != 1 {
		t.Errorf("lock files: %v", l)
	}
	for _, q := range w.Asked {
		if strings.Contains(q, "secret") {
			t.Errorf("a private name went out: %s", q)
		}
		if strings.Contains(q, "/new/latest") {
			t.Error("asked for the newest version again")
		}
	}

	// Nobody knows the versions: then the checks may not look complete.
	w.Down = map[string]bool{"registry.npmjs.org": true}
	res = check(t, w, files, func(o *Options) { private(o); o.Only = []string{"vuln"} })
	for _, c := range res.Report.Checks {
		if c.Status != scanner.StatusError || !strings.Contains(c.Note, "new") {
			t.Errorf("%s: %s %q %q", c.Category, c.Status, c.Error, c.Note)
		}
	}
	w.Down = nil
	res = check(t, w, files, func(o *Options) {
		private(o)
		o.Only, o.Offline, o.Client = []string{"vuln"}, true, nil
		t.Setenv("PACKGO_CACHE_DIR", t.TempDir())
	})
	if len(res.Report.Unavailable()) == 0 {
		t.Error("offline without a cache, but the check says it ran")
	}
}

// If a service doesn't answer, the report says so and is not green.
func TestServiceDown(t *testing.T) {
	pkg := `{"name": "app", "dependencies": {"left": "^1.0.0"}}`
	for _, host := range []string{"api.osv.dev", "api.deps.dev", "registry.npmjs.org"} {
		w := &testnet.World{NPM: npm{"left": {"1.0.0": {}}}, Down: map[string]bool{host: true}}
		res := check(t, w, map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "left@1.0.0"), "a.js": "import 'left'"}, nil)
		if len(res.Report.Unavailable()) == 0 && len(res.Report.FailedChecks()) == 0 {
			t.Errorf("%s doesn't answer, but every check says it ran", host)
		}
		for _, c := range append(res.Report.Unavailable(), res.Report.FailedChecks()...) {
			if c.Note+c.Error == "" {
				t.Errorf("%s: check %s gives no reason", host, c.Category)
			}
		}
	}
	// Nobody knows which vulnerabilities attackers use: that is said, and the
	// vulnerabilities themselves are still there. One address of CISA's is
	// enough.
	w := &testnet.World{NPM: npm{"left": {"1.0.0": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "left", Severity: "LOW", KEV: true, Aliases: []string{"CVE-2024-1"}}}}
	for _, down := range [][]string{{"raw.githubusercontent.com"}, {"raw.githubusercontent.com", "www.cisa.gov"}} {
		w.Down = map[string]bool{}
		for _, h := range down {
			w.Down[h] = true
		}
		res := check(t, w, map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "left@1.0.0"), "a.js": "import 'left'"}, nil)
		rule, failed := "vuln.exploited", 0
		if len(down) == 2 {
			rule, failed = "vuln.known", 1
		}
		if n := len(res.Report.FailedChecks()); n != failed || !slices.ContainsFunc(res.Report.Findings, func(f scanner.Finding) bool { return f.RuleID == rule }) {
			t.Errorf("without %q: %d failed checks, want %d and a finding of %s", down, n, failed, rule)
		}
	}
	w = &testnet.World{NPM: npm{"left": {"1.0.0": {}}}}
	res := check(t, w, map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "left@1.0.0"), "a.js": "import 'left'"}, func(o *Options) { o.Offline, o.Client = true, nil; t.Setenv("PACKGO_CACHE_DIR", t.TempDir()) })
	if len(res.Report.Unavailable()) == 0 {
		t.Error("offline without a cache, but every check says it ran")
	}
}

func step(res *Result, action, pkg string) *scanner.Step {
	for i, s := range res.Report.Plan {
		if s.Action == action && strings.Contains(s.Package, pkg) {
			return &res.Report.Plan[i]
		}
	}
	return nil
}

func steps(res *Result) string {
	var out []string
	for _, s := range res.Report.Plan {
		out = append(out, s.Action+" "+s.Package+" "+s.From+" -> "+s.To+": "+s.Command+" | "+s.Why)
	}
	return strings.Join(out, "\n")
}

// The plan finds the smallest step that closes a vulnerability.
func TestPlan(t *testing.T) {
	deps := func(name, rng string) testnet.Version { return testnet.Version{Deps: map[string]string{name: rng}} }
	bad := testnet.Vuln{ID: "GHSA-1", Package: "deep", Severity: "HIGH", Summary: "Bad thing", Fixed: "1.0.5"}
	for _, c := range []struct {
		name  string
		world *testnet.World
		pkg   string
		lock  []string
		want  string // action, package
		cmd   string
	}{
		{"within the range", &testnet.World{NPM: npm{"top": {"1.0.0": deps("deep", "^1.0.0")}, "deep": {"1.0.0": {}, "1.0.5": {}}}},
			`{"name": "app", "dependencies": {"top": "^1.0.0"}}`, []string{"top@1.0.0", "deep@1.0.0"}, "refresh package-lock.json", "npm update"},
		{"parent has a release that takes the fix", &testnet.World{NPM: npm{"top": {"1.0.0": deps("deep", "1.0.0"), "2.0.0": deps("deep", "1.0.5"), "3.0.0": deps("deep", "1.0.5")}, "deep": {"1.0.0": {}, "1.0.5": {}}}},
			`{"name": "app", "dependencies": {"top": "^1.0.0"}}`, []string{"top@1.0.0", "deep@1.0.0"}, "upgrade top", "npm install top@^3.0.0"},
		{"nobody takes the fix", &testnet.World{NPM: npm{"top": {"1.0.0": deps("deep", "1.0.0")}, "deep": {"1.0.0": {}, "1.0.5": {}}}},
			`{"name": "app", "dependencies": {"top": "^1.0.0"}}`, []string{"top@1.0.0", "deep@1.0.0"}, "override deep", `in package.json: "overrides": {"deep": "^1.0.5"}`},
		{"declared, out of range", &testnet.World{NPM: npm{"deep": {"1.0.0": {}, "1.0.5": {}}}},
			`{"name": "app", "dependencies": {"deep": "1.0.0"}}`, []string{"deep@1.0.0"}, "upgrade deep", "npm install deep@^1.0.5"},
	} {
		c.world.Vulns = []testnet.Vuln{bad}
		res := check(t, c.world, map[string]string{"package.json": c.pkg, "package-lock.json": c.world.Lock(c.pkg, c.lock...), "a.js": "import 'top'; import 'deep'"}, func(o *Options) { o.Only = []string{"vuln"} })
		action, pkg, _ := strings.Cut(c.want, " ")
		if s := step(res, action, pkg); s == nil || !strings.HasPrefix(s.Command, c.cmd) || len(res.Report.Plan) != 1 {
			t.Errorf("%s: want one step %q with %q, got\n%s", c.name, c.want, c.cmd, steps(res))
		}
	}

	// Nothing to do but wait, and unused packages take their problems along.
	w := &testnet.World{NPM: npm{"top": {"1.0.0": deps("deep", "1.0.0")}, "deep": {"1.0.0": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "deep", Severity: "HIGH", Summary: "Bad thing"}}}
	pkg := `{"name": "app", "dependencies": {"top": "^1.0.0"}}`
	files := map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "top@1.0.0", "deep@1.0.0"), "a.js": "import 'top'"}
	if res := check(t, w, files, nil); step(res, "wait", "deep") == nil {
		t.Errorf("no step to wait:\n%s", steps(res))
	}
	files["a.js"] = "import 'fs'"
	res := check(t, w, files, nil)
	if s := step(res, "remove", "top"); s == nil || s.Removes != 2 || len(s.Fixes) < 2 || step(res, "wait", "deep") != nil {
		t.Errorf("removing top closes everything:\n%s", steps(res))
	}
}

// Packages that are released together move together.
func TestPlanKeepsFamiliesTogether(t *testing.T) {
	v := func(dep string) map[string]testnet.Version {
		return map[string]testnet.Version{"1.0.0": {Deps: map[string]string{"deep": "1.0.0"}}, "2.0.0": {Deps: map[string]string{"deep": "1.0.5"}}}
	}
	w := &testnet.World{NPM: npm{"@kit/core": v(""), "@kit/theme": v(""), "deep": {"1.0.0": {}, "1.0.5": {}}}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "deep", Severity: "HIGH", Summary: "Bad thing", Fixed: "1.0.5"}}}
	pkg := `{"name": "app", "dependencies": {"@kit/core": "1.0.0", "@kit/theme": "1.0.0"}}`
	res := check(t, w, map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "@kit/core@1.0.0", "@kit/theme@1.0.0", "deep@1.0.0"), "a.js": "import '@kit/core'; import '@kit/theme'"}, func(o *Options) { o.Only = []string{"vuln"} })
	if len(res.Report.Plan) != 1 || res.Report.Plan[0].Command != "npm install @kit/core@^2.0.0 @kit/theme@^2.0.0" {
		t.Errorf("want one step:\n%s", steps(res))
	}
}

// npm refuses packages that don't accept each other, so they move in one
// command: tool 2 needs lint 9 or later, and the plugin for lint 8 needs its
// own new version then.
func TestPlanKeepsPeersTogether(t *testing.T) {
	w := &testnet.World{NPM: npm{
		"tool":  {"1.0.0": {Peers: map[string]string{"lint": "^8.0.0"}}, "2.0.0": {Peers: map[string]string{"lint": "^9.0.0 || ^10.0.0"}}},
		"lint":  {"8.0.0": {}, "9.0.0": {}, "10.0.0": {}},
		"plug":  {"3.0.0": {Peers: map[string]string{"lint": "^8.0.0"}}, "4.0.0": {Peers: map[string]string{"lint": "^8.0.0 || ^9.0.0"}}},
		"alone": {"1.0.0": {}},
	}, Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "tool", Severity: "HIGH", Summary: "Bad thing", Fixed: "2.0.0"}}}
	pkg := `{"name": "app", "dependencies": {"tool": "^1.0.0"}, "devDependencies": {"lint": "^8.0.0", "plug": "^3.0.0", "alone": "^1.0.0"}}`
	files := map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "tool@1.0.0", "lint@8.0.0", "plug@3.0.0", "alone@1.0.0"), "a.js": "import 'tool'; import 'lint'; import 'plug'; import 'alone'"}
	res := check(t, w, files, func(o *Options) { o.Only = []string{"vuln"} })
	if len(res.Report.Plan) != 1 || res.Report.Plan[0].Command != "npm install tool@^2.0.0 lint@^9.0.0 plug@^4.0.0 --legacy-peer-deps\nnpm install" || res.Report.Plan[0].Note == "" {
		t.Errorf("want one step with all three:\n%s", steps(res))
	}

	// Nothing fits: the step says so instead of failing later.
	w.NPM["plug"] = map[string]testnet.Version{"3.0.0": {Peers: map[string]string{"lint": "^8.0.0"}}}
	res = check(t, w, files, func(o *Options) { o.Only = []string{"vuln"} })
	if len(res.Report.Plan) != 1 || !strings.Contains(res.Report.Plan[0].Note, "plug@3.0.0 works only with lint ^8.0.0") {
		t.Errorf("want a warning:\n%s%+v", steps(res), res.Report.Plan)
	}
}

// What was accepted is not in the plan either, and an entry that does nothing
// is named.
func TestIgnore(t *testing.T) {
	w := &testnet.World{NPM: npm{"a": {"1.0.0": {}, "2.0.0": {}}, "b": {"1.0.0": {}, "2.0.0": {}}}, Vulns: []testnet.Vuln{
		{ID: "GHSA-1", Package: "a", Severity: "HIGH", Summary: "Bad thing", Fixed: "2.0.0"}, {ID: "GHSA-2", Package: "b", Severity: "HIGH", Summary: "Bad thing", Fixed: "2.0.0"}}}
	pkg := `{"name": "app", "dependencies": {"a": "^1.0.0", "b": "^1.0.0"}}`
	res := check(t, w, map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "a@1.0.0", "b@1.0.0"), "a.js": "import 'a'; import 'b'"}, func(o *Options) {
		o.Only = []string{"vuln"}
		o.Ignore = []scanner.Suppression{{Rule: "vuln.known", URL: "a"}, {Rule: "vuln.known", URL: "c"}, {Rule: "license.denied"}}
	})
	if len(res.Report.Findings) != 1 || len(res.Report.Accepted) != 1 || len(res.Report.Plan) != 1 || res.Report.Plan[0].Package != "b" {
		t.Errorf("a is accepted: %+v\n%s", res.Report.Accepted, steps(res))
	}
	if len(res.Unused) != 1 || res.Unused[0].URL != "c" {
		t.Errorf("only the entry for c is useless: %+v", res.Unused)
	}
}

// A comment can't load a package. If that one has a command, the text may
// tell people to type it.
func TestOnlyCommentsNameIt(t *testing.T) {
	w := &testnet.World{NPM: npm{"left-pad": {"1.0.0": {}}, "run-me": {"1.0.0": {Bin: []string{"run-me"}}}}}
	res := check(t, w, map[string]string{
		"package.json": `{"name": "app", "private": true, "dependencies": {"left-pad": "1.0.0"}, "devDependencies": {"run-me": "1.0.0"}}`,
		"index.js":     "// left-pad was here\n",
		"README.md":    "Use `npx run-me` to start.\n",
	}, nil)
	for _, want := range []string{"hygiene.unused medium likely | Unused package: left-pad", "hygiene.unused-dev low review | Unused development package: run-me"} {
		if !has(res, want) {
			t.Errorf("no %q in\n%s", want, all(res))
		}
	}
}
