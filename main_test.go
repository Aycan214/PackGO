package main

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/testnet"
)

// quiet sends the report for people nowhere while a test runs.
func quiet(t *testing.T) {
	t.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = null, null
	t.Cleanup(func() {
		os.Stdout, os.Stderr = stdout, stderr
		null.Close()
		_ = i18n.SetLang("en")
	})
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	t.Setenv("PACKGO_LANG", "")
}

const (
	weakApp  = "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"weak\": \"^1.0.0\",\n    \"idle\": \"^1.0.0\"\n  }\n}\n"
	cleanApp = "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"idle\": \"^1.0.0\"\n  }\n}\n"
)

// projects writes a few projects into a new working directory: weak has a
// vulnerable and an unused package, clean has nothing, broken has a lock file
// nobody can read, nothing has no packages at all.
func projects(t *testing.T) *testnet.World {
	t.Helper()
	w := &testnet.World{NPM: map[string]map[string]testnet.Version{"weak": {"1.0.0": {}, "1.0.1": {}}, "idle": {"1.0.0": {}}},
		Vulns: []testnet.Vuln{{ID: "GHSA-1", Package: "weak", Fixed: "1.0.1", Severity: "HIGH", Summary: "it leaks <script>alert(1)</script>"}}}
	client = w.Client(t)
	t.Cleanup(func() { client = nil })
	t.Chdir(testnet.Write(t, t.TempDir(), map[string]string{
		"weak/package.json": weakApp, "weak/package-lock.json": w.Lock(weakApp, "weak@1.0.0", "idle@1.0.0"), "weak/a.js": "import 'weak'\n",
		"clean/package.json": cleanApp, "clean/package-lock.json": w.Lock(cleanApp, "idle@1.0.0"), "clean/a.js": "import 'idle'\n",
		"broken/package.json": cleanApp, "broken/package-lock.json": "{", "broken/a.js": "import 'idle'\n",
		"nothing/readme.md": "nothing\n",
	}))
	return w
}

func TestExitCodes(t *testing.T) {
	quiet(t)
	projects(t)
	for _, tc := range []struct {
		args string
		want int
	}{
		{"clean", exitOK},
		{"check clean --fail-on low", exitOK},
		{"--fail-on low clean/package.json", exitOK},
		{"weak", exitOK}, // no gate
		{"weak --fail-on high", exitGateFailed},
		{"weak --fail-on critical", exitOK},
		{"weak --fail-on medium --skip vuln", exitGateFailed}, // the unused one
		{"weak --fail-on medium --skip vuln,hygiene.unused", exitOK},
		{"weak --fail-on medium --skip vuln --keep idle", exitOK},
		{"weak --fail-on medium --only lockfile", exitOK},
		{"broken --fail-on critical", exitGateFailed}, // unreadable is not safe
		{"broken", exitOK},
		{"nothing", exitError}, // nothing was checked
		{"nothing --fail-on high", exitError},
		{"missing", exitError},
		{"weak clean", exitError},
		{"clean --fail-on hihg", exitError},
		{"clean --only nope", exitError},
		{"clean --cooldown soon", exitError},
		{"clean --output-format jsn", exitError},
		{"clean --output-file x.json", exitError},
		{"clean --no-such-flag", exitError},
		{"clean --config missing.yml", exitError},
		{"clean --baseline missing.json", exitError},
		{"clean --lang xx", exitError},
		{"--version", exitOK},
		{"version", exitOK},
		{"-h", exitOK},
		{"help", exitOK},
		{"rules", exitOK},
		{"rules hygiene", exitOK},
		{"rules hygiene.unused", exitOK},
		{"rules nope", exitError},
		{"why idle clean", exitOK},
		{"why nope clean", exitError},
		{"why", exitError},
		{"fix weak", exitOK},
		{"fix nothing", exitError},
		{"undo weak", exitOK}, // there is nothing to take back
	} {
		_ = i18n.SetLang("en")
		if got := run(strings.Fields(tc.args)); got != tc.want {
			t.Errorf("packgo %s: exit %d, want %d", tc.args, got, tc.want)
		}
	}
	if data, _ := os.ReadFile("weak/package.json"); string(data) != weakApp {
		t.Error("fix without --write changed the project")
	}
}

func TestReports(t *testing.T) {
	quiet(t)
	projects(t)
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	args := []string{"weak", "--fail-on", "high", "--output-format", "json,sarif,markdown,junit,html,gitlab", "--output-dir", "out", "--badge", "out/badge.svg"}
	if got := run(args); got != exitGateFailed {
		t.Fatalf("exit %d", got)
	}
	read := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if !strings.Contains(read(summary), "weak") {
		t.Error("the summary for GitHub is empty")
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(read("out/packgo-report.json")), &doc); err != nil {
		t.Fatal(err)
	}
	// The contract shared with the other Larch tools: one parser reads the
	// reports of all of them.
	for _, key := range []string{"schema_version", "tool", "target", "started_at", "finished_at", "duration_ms", "interrupted", "baseline_applied", "summary", "readiness", "gate", "gates", "checks", "findings", "plan", "packages", "sources", "coverage"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("the JSON report has no %q", key)
		}
	}
	find := func(rule string) map[string]any {
		for _, f := range doc["findings"].([]any) {
			if f := f.(map[string]any); f["rule_id"] == rule {
				return f
			}
		}
		t.Fatalf("no finding of %s", rule)
		return nil
	}
	finding := find("vuln.known")
	for _, key := range []string{"rule_id", "check", "category", "title", "severity", "url", "line", "evidence", "description", "remediation", "references", "fingerprint", "new", "confidence", "package", "fix"} {
		if _, ok := finding[key]; !ok {
			t.Errorf("a finding has no %q", key)
		}
	}
	if finding["url"] != "package.json" || finding["line"] != 4.0 || finding["severity"] != "high" {
		t.Errorf("%v at %v:%v", finding["severity"], finding["url"], finding["line"])
	}

	var sarif struct {
		Runs []struct {
			Results []struct {
				RuleID    string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(read("out/packgo-report.sarif")), &sarif); err != nil {
		t.Fatal(err)
	}
	if n := len(sarif.Runs[0].Results); n != len(doc["findings"].([]any)) {
		t.Errorf("SARIF has %d results, JSON %d", n, len(doc["findings"].([]any)))
	}
	for _, r := range sarif.Runs[0].Results {
		if len(r.Locations) == 0 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Errorf("SARIF: %s has no place", r.RuleID)
		}
	}

	var junit struct {
		Failures int `xml:"failures,attr"`
	}
	if err := xml.Unmarshal([]byte(read("out/packgo-junit.xml")), &junit); err != nil || junit.Failures == 0 {
		t.Errorf("JUnit: err=%v %+v", err, junit)
	}
	if md := read("out/packgo-report.md"); !strings.Contains(md, "❌") || !strings.Contains(md, "npm update") || strings.Contains(md, "<script>") {
		t.Errorf("Markdown:\n%s", md)
	}
	if html := read("out/packgo-report.html"); !strings.Contains(html, "vuln.known") || !strings.Contains(html, "script-src 'sha256-") || strings.Contains(html, "<script>alert") {
		t.Error("the HTML report lacks its finding or its CSP, or lets text of an advisory in as code")
	}
	if !strings.Contains(read("out/badge.svg"), "<svg") {
		t.Error("no badge")
	}

	// A Turkish report has no English left in it, apart from names and the
	// words of the advisory.
	run([]string{"weak", "--lang", "tr", "--html", "tr.html"})
	for _, english := range []string{"Known vulnerabilities", "How to fix", "What to do", "Package health", "declared", "Your packages", "nothing in the project"} {
		if strings.Contains(read("tr.html"), english) {
			t.Errorf("the Turkish report still says %q", english)
		}
	}
	_ = i18n.SetLang("en")

	// Running again with the report as baseline: known, so the gate passes.
	if got := run([]string{"weak", "--fail-on", "high", "--baseline", "out/packgo-report.json"}); got != exitOK {
		t.Errorf("with a baseline: exit %d", got)
	}
}

// fix --write changes the files, checks again, and undo brings them back.
func TestFixAndUndo(t *testing.T) {
	quiet(t)
	w := projects(t)
	lock, _ := os.ReadFile("weak/package-lock.json")
	if got := run([]string{"fix", "weak", "--write"}); got != exitOK {
		t.Fatalf("exit %d", got)
	}
	data, _ := os.ReadFile("weak/package.json")
	if want := strings.Replace(weakApp, ",\n    \"idle\": \"^1.0.0\"", "", 1); string(data) != want {
		t.Errorf("package.json:\n%s", data)
	}
	if now, _ := os.ReadFile("weak/package-lock.json"); strings.Contains(string(now), "idle") || !strings.Contains(string(now), "node_modules/weak") {
		t.Errorf("package-lock.json:\n%s", now)
	}
	if got := run([]string{"undo", "weak"}); got != exitOK {
		t.Fatalf("undo: exit %d", got)
	}
	data, _ = os.ReadFile("weak/package.json")
	if now, _ := os.ReadFile("weak/package-lock.json"); string(data) != weakApp || string(now) != string(lock) {
		t.Error("undo did not bring the files back")
	}
	_ = w
}

func TestConfigFile(t *testing.T) {
	quiet(t)
	projects(t)
	write := func(text string) {
		if err := os.WriteFile("weak/.packgo.yml", []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("fail-on: high # gate\nkeep: [idle]\n")
	if got := run([]string{"weak"}); got != exitGateFailed {
		t.Errorf("the config's gate was not used: exit %d", got)
	}
	if got := run([]string{"weak", "--fail-on", "critical"}); got != exitOK {
		t.Errorf("the command line must win over the config: exit %d", got)
	}
	write("fail-on: medium\nkeep: [idle]\nignore:\n  - rule: vuln.known\n    url: weak\n    reason: checked by hand\n  - rule: vuln.known\n    reason: checked by hand\n")
	if got := run([]string{"weak"}); got != exitOK {
		t.Errorf("the ignore entry was not used: exit %d", got)
	}
	write("fail-on: medium\nkeep: [idle]\nignore:\n  - rule: vuln.known\n    reason: until the release\n    until: 2024-01-01\n")
	if got := run([]string{"weak"}); got != exitGateFailed {
		t.Errorf("an entry that has expired still counts: exit %d", got)
	}
	write("fail-onn: high\n")
	if got := run([]string{"weak"}); got != exitError {
		t.Errorf("a typo in the config was accepted: exit %d", got)
	}
}

func TestParseConfigErrors(t *testing.T) {
	for _, text := range []string{"skip: [vuln\n  x", "\tfail-on: high", "ignore:\n  - rule: a.b", "ignore:\n  - rule: a.b\n    reason: x\n    until: soon", "fail-on:", "tables:\n  a: 1"} {
		if _, err := parseConfig([]byte(text)); err == nil {
			t.Errorf("accepted:\n%s", text)
		}
	}
	cfg, err := parseConfig([]byte("\r\nonly: [vuln, 'supply']\r\nkeep:\r\n  - \"@a/*\"\r\n"))
	if err != nil || !slices.Equal(cfg.lists["only"], []string{"vuln", "supply"}) || !slices.Equal(cfg.lists["keep"], []string{"@a/*"}) {
		t.Errorf("cfg=%+v err=%v", cfg, err)
	}
}
