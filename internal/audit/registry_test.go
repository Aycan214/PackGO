package audit

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/testnet"
)

// doubts is a project with a package for every reason to ask npm, and a
// hundred without one.
func doubts() (*testnet.World, map[string]string) {
	below := map[string]string{"bad-below": "^1.0.0"}
	w := &testnet.World{NPM: npm{
		"top": {"1.0.0": {Deps: below}, "1.1.0": {Deps: below}, "2.0.0": {Deps: map[string]string{"bad-below": "^2.0.0"}}},
		// Vulnerable, and declared without an import: for a package that asks
		// for it, for its command, and for nothing.
		"bad-peer":  {"1.0.0": {}, "1.0.1": {}},
		"bad-tool":  {"1.0.0": {Bin: []string{"mill"}}, "1.0.1": {}},
		"bad-idle":  {"1.0.0": {}, "1.0.1": {}},
		"bad-below": {"1.0.0": {}, "2.0.0": {}},
		"wants":     {"1.0.0": {Deps: map[string]string{"deeper": "^1.0.0"}}},
		"deeper":    {"1.0.0": {Peers: map[string]string{"bad-peer": "^1.0.0"}}},
		"taken":     {"1.0.0": {}},
	}}
	declared := []string{"top", "bad-peer", "bad-tool", "bad-idle", "wants", "taken"}
	lock := "# yarn lockfile v1\n\n"
	add := func(name, version string, deps ...string) {
		lock += fmt.Sprintf("\n%s@^1.0.0:\n  version \"%s\"\n  resolved \"https://registry.yarnpkg.com/%s/-/%[1]s-%[2]s.tgz#0123456789012345678901234567890123456789\"\n", name, version, name)
		if len(deps) > 0 {
			lock += "  dependencies:\n"
			for _, d := range deps {
				lock += "    " + d + " \"^1.0.0\"\n"
			}
		}
	}
	var many []string
	for i := range 100 {
		name := fmt.Sprintf("many-%d", i)
		w.NPM[name] = map[string]testnet.Version{"1.0.0": {}}
		add(name, "1.0.0")
		many = append(many, name)
	}
	add("top", "1.0.0", append(many, "bad-below")...)
	add("bad-peer", "1.0.0")
	add("bad-tool", "1.0.0")
	add("bad-idle", "1.0.0")
	add("bad-below", "1.0.0")
	add("wants", "1.0.0", "deeper")
	add("deeper", "1.0.0")
	add("taken", "1.0.5") // the registry has only 1.0.0 now
	for _, n := range []string{"bad-peer", "bad-tool", "bad-idle", "bad-below"} {
		fixed := "1.0.1"
		if n == "bad-below" {
			fixed = "2.0.0"
		}
		w.Vulns = append(w.Vulns, testnet.Vuln{ID: "GHSA-" + n, Package: n, Severity: "HIGH", Summary: "Bad thing", Fixed: fixed})
	}
	pkg := `{"name": "app", "scripts": {"build": "mill src"}, "dependencies": {`
	for i, n := range declared {
		if i > 0 {
			pkg += ", "
		}
		pkg += `"` + n + `": "^1.0.0"`
	}
	return w, map[string]string{"package.json": pkg + "}}", "yarn.lock": lock, "a.js": "import 'top'; import 'wants'; import 'taken'"}
}

func onlyVuln(o *Options) { o.Only = []string{"vuln", "malware"} }

// risks describes the vulnerabilities, malware and what to do about them.
func risks(res *Result) string {
	var out []string
	for _, f := range res.Report.Findings {
		if f.Category == scanner.CategoryVuln || f.Category == scanner.CategoryMalware {
			why := ""
			if f.Priority != nil {
				why = strings.Join(f.Priority.Reasons, "; ")
			}
			out = append(out, describe(f)+" | "+f.Remediation+" | "+why)
		}
	}
	return strings.Join(out, "\n")
}

func plain(res *Result) string { return risks(res) + "\n" + steps(res) }

func asked(w *testnet.World, words ...string) (n int, list string) {
	l := w.Leaked(words...)
	return len(l), strings.Join(l, "\n")
}

// A scan for vulnerabilities asks the npm registry only about what nobody else
// knows, and still says the same as a complete one.
func TestVulnAsksRegistryLittle(t *testing.T) {
	w, files := doubts()
	complete := check(t, w, files, nil)
	if n, list := asked(w, "/latest"); n > 0 {
		t.Errorf("the registry counts these questions, and there is another way:\n%s", list)
	}
	w.Asked = nil
	res := check(t, w, files, onlyVuln)
	if a, b := risks(complete), risks(res); a != b {
		t.Errorf("complete:\n%s\nonly vulnerabilities:\n%s", a, b)
	}
	for _, want := range []string{"vuln.known high confirmed | Known vulnerability: bad-peer", "vuln.known high confirmed | Known vulnerability: bad-tool", "vuln.known medium confirmed | Known vulnerability: bad-idle", "malware.removed-version", "taken@1.0.5"} {
		if !strings.Contains(risks(res), want) {
			t.Errorf("no %q in\n%s", want, risks(res))
		}
	}

	// Without doubtful packages, only one question about each package that
	// brings vulnerabilities along, and those about the version that is gone.
	for _, n := range []string{"bad-peer", "bad-tool", "bad-idle"} {
		files["a.js"] += "; import '" + n + "'"
	}
	w.Asked = nil
	res = check(t, w, files, onlyVuln)
	if n, list := asked(w, "registry.npmjs.org"); n > 12 {
		t.Errorf("%d questions to the registry about 108 packages:\n%s", n, list)
	}
	if s := step(res, "upgrade", "top"); s == nil || s.To != "2.0.0" {
		t.Errorf("plan:\n%s", steps(res))
	}
}

func result(res *Result, c scanner.Category) scanner.CheckResult {
	i := slices.IndexFunc(res.Report.Checks, func(x scanner.CheckResult) bool { return x.Category == c })
	if i < 0 {
		return scanner.CheckResult{}
	}
	return res.Report.Checks[i]
}

// The registry wants to be left alone for a minute. That costs no
// vulnerability and hardly any time, and the report says what it means.
func TestRegistryRefuses(t *testing.T) {
	w, files := doubts()
	files["yarn.lock"] = strings.Replace(files["yarn.lock"], `version "1.0.5"`, `version "1.0.0"`, 1)
	good := check(t, w, files, onlyVuln)
	for name, off := range map[string]func(*testnet.World){
		"refuses": func(w *testnet.World) { w.Busy = map[string]int{"registry.npmjs.org": 60} },
		"is down": func(w *testnet.World) { w.Down = map[string]bool{"registry.npmjs.org": true} },
	} {
		w, _ := doubts()
		off(w)
		began := time.Now()
		res := check(t, w, files, onlyVuln)
		if d := time.Since(began); d > 5*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
		if n, list := asked(w, "registry.npmjs.org"); name == "refuses" && n > 130 {
			t.Errorf("%d more questions after the refusal:\n%s", n, list)
		}
		ids := func(res *Result) string {
			var out []string
			for _, f := range res.Report.Findings {
				out = append(out, f.RuleID+" "+f.Package.ID()+" "+f.Remediation)
			}
			slices.Sort(out)
			return strings.Join(out, "\n")
		}
		if a, b := ids(good), ids(res); a != b {
			t.Errorf("%s: want\n%s\ngot\n%s", name, a, b)
		}
		for _, c := range []scanner.Category{scanner.CategoryVuln, scanner.CategoryMalware} {
			if x := result(res, c); x.Status != scanner.StatusOK {
				t.Errorf("%s: %s is %s: %s %s", name, c, x.Status, x.Error, x.Note)
			}
		}
		if n := strings.Join(res.Report.Notes, "\n"); !strings.Contains(n, "npm registry") || !strings.Contains(n, "plan") {
			t.Errorf("%s: the report doesn't say that the plan is not confirmed: %q", name, n)
		}

		// A version that only the registry could know about: nobody can say
		// whether it was taken down.
		w.Fresh = map[string]bool{"many-7@1.0.0": true}
		res = check(t, w, files, onlyVuln)
		if x := result(res, scanner.CategoryMalware); x.Status != scanner.StatusError || x.Error == "" {
			t.Errorf("%s: malware is %s %q", name, x.Status, x.Error)
		}
		if x := result(res, scanner.CategoryVuln); x.Status != scanner.StatusOK {
			t.Errorf("%s: vulnerabilities are %s %q", name, x.Status, x.Error)
		}
		if v := scanner.ComputeReadiness(res.Report); v.Verdict != scanner.VerdictIncomplete {
			t.Errorf("%s: %s", name, v.Verdict)
		}
	}
}

// Nothing blocks, but nobody could confirm what the plan says: "ready" alone
// would hide that.
func TestReadyWithoutRegistry(t *testing.T) {
	pkg := `{"name": "app", "dependencies": {"top": "^1.0.0"}}`
	w := &testnet.World{NPM: npm{"top": {"1.0.0": {Deps: map[string]string{"deep": "1.0.0"}}, "2.0.0": {Deps: map[string]string{"deep": "1.0.1"}}}, "deep": {"1.0.0": {}, "1.0.1": {}}},
		Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "deep", Severity: "LOW", Fixed: "1.0.1"}}}
	files := map[string]string{"package.json": pkg, "package-lock.json": w.Lock(pkg, "top@1.0.0", "deep@1.0.0"), "a.js": "import 'top'"}
	if v := scanner.ComputeReadiness(check(t, w, files, onlyVuln).Report); v.Verdict != scanner.VerdictReady || strings.Contains(v.Reason, "note") {
		t.Errorf("%s: %s", v.Verdict, v.Reason)
	}
	w.Busy = map[string]int{"registry.npmjs.org": 60}
	if v := scanner.ComputeReadiness(check(t, w, files, onlyVuln).Report); v.Verdict != scanner.VerdictReady || !strings.Contains(v.Reason, "plan") {
		t.Errorf("%s: %s", v.Verdict, v.Reason)
	}
}

// Several runs with the same cache at the same time get the same result, also
// while the registry refuses to answer.
func TestSharedCache(t *testing.T) {
	for _, busy := range []int{0, 60} {
		w, files := doubts()
		w.Busy = map[string]int{"registry.npmjs.org": busy}
		dir, project := t.TempDir(), testnet.Write(t, t.TempDir(), files)
		var out [6]string
		var wg sync.WaitGroup
		for i := range out {
			wg.Go(func() {
				res, err := Run(t.Context(), Options{Target: project, Now: now, Only: []string{"vuln", "malware"}, Client: httpx.New(httpx.Options{Dir: dir, Transport: w})})
				if err != nil {
					t.Error(err)
					return
				}
				out[i] = plain(res) + fmt.Sprint(res.Report.Checks)
			})
		}
		wg.Wait()
		for i := range out {
			if out[i] == "" || out[i] != out[0] {
				t.Errorf("run %d differs from the first:\n%s\n\n%s", i, out[i], out[0])
			}
		}
	}
}
