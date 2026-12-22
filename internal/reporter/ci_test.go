package reporter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/theme"
)

func ciReport() *scanner.Report {
	rep := &scanner.Report{}
	for i := range 13 {
		rep.Findings = append(rep.Findings, scanner.Finding{RuleID: "vuln.known", Category: scanner.CategoryVuln, Title: "Known, bad: thing", Severity: scanner.SeverityHigh, URL: "web/a,b.json", Line: 3 + i,
			Evidence: "evidence ::error::x", Remediation: "Do it\nin two steps, 100% safe", Fingerprint: strings.Repeat("f", i+1), New: true, Fix: &scanner.Fix{Command: "npm update"}})
	}
	rep.Findings[1].Severity, rep.Findings[2].Confidence, rep.Findings[3].New = scanner.SeverityLow, scanner.ConfidenceReview, false
	return rep
}

func TestGitHubAnnotations(t *testing.T) {
	rep := ciReport()
	rep.BaselineApplied = true
	lines := strings.Split(strings.TrimSpace(string(RenderGitHub(rep))), "\n")
	if !strings.HasPrefix(lines[0], "::error file=web/a%2Cb.json,line=3,title=HIGH Known%2C bad%3A thing") || !strings.Contains(lines[0], "%0Ain two steps, 100%25 safe") || !strings.Contains(lines[0], "npm update") {
		t.Errorf("got %s", lines[0])
	}
	kinds := map[string]int{}
	for _, l := range lines {
		kinds[strings.FieldsFunc(l, func(r rune) bool { return r == ':' || r == ' ' })[0]]++
	}
	// 13 findings: one low, one to review, one known already.
	if kinds["error"] != 10 || kinds["warning"] != 1 || kinds["notice"] != 1 {
		t.Errorf("%v", kinds)
	}
	if out := string(RenderGitHub(ciReport())); strings.Count(out, "::error file") != 10 || !strings.Contains(out, "1 more finding(s)") {
		t.Errorf("GitHub shows ten at most, and the rest has to be mentioned:\n%s", out)
	}
}

func TestGitLab(t *testing.T) {
	data, err := RenderGitLab(ciReport())
	if err != nil {
		t.Fatal(err)
	}
	var out []struct {
		Description, Fingerprint, Severity string
		CheckName                          string `json:"check_name"`
		Location                           struct {
			Path  string
			Lines struct{ Begin int }
		}
	}
	if err := json.Unmarshal(data, &out); err != nil || len(out) != 13 || out[0].Severity != "critical" || out[1].Severity != "minor" || out[0].CheckName != "vuln.known" || out[0].Location.Path != "web/a,b.json" || out[0].Location.Lines.Begin != 3 || out[0].Fingerprint == "" {
		t.Errorf("%v %+v", err, out)
	}
	if data, _ := RenderGitLab(&scanner.Report{}); strings.TrimSpace(string(data)) != "[]" {
		t.Errorf("an empty report must be a list: %s", data)
	}
}

func TestDiff(t *testing.T) {
	var b strings.Builder
	RenderDiff(&b, theme.New(nil), "a.json", "one\ntwo\nthree\nfour\nfive\nsix\nseven\n", "one\ntwo\n2.5\nthree\nfour\nfive\nsix\n7\x1b[2J\n")
	got := b.String()
	for _, want := range []string{"+ 2.5", "- seven", "+ 7", "    two"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "+ three") || strings.Contains(got, "\x1b[2J") {
		t.Error(got)
	}
}
