package scanner

import (
	"testing"
	"time"
)

func report(findings ...Finding) *Report {
	r := &Report{Coverage: Coverage{Manifests: []string{"package.json"}}, Findings: findings}
	for _, c := range AllCategories {
		r.Checks = append(r.Checks, CheckResult{ID: string(c), Category: c, Status: StatusOK})
	}
	return r
}

func finding(sev Severity, cat Category, conf Confidence, name string) Finding {
	f := NewFinding(Rule{ID: string(cat) + ".x", Category: cat, Severity: sev}, Place{"package.json", 1}, "npm", name)
	f.Confidence = conf
	f.Package = &PackageRef{Ecosystem: "npm", Name: name, Version: "1.0.0"}
	return f
}

func TestReadiness(t *testing.T) {
	critical := finding(SeverityCritical, CategoryLicense, ConfidenceConfirmed, "a")
	high := finding(SeverityHigh, CategoryLicense, ConfidenceConfirmed, "b")
	review := finding(SeverityCritical, CategoryLicense, ConfidenceReview, "c")
	var many []Finding
	for range 200 {
		many = append(many, finding(SeverityLow, CategoryUpkeep, ConfidenceConfirmed, "d"))
	}
	for name, tc := range map[string]struct {
		rep     *Report
		change  func(*Report)
		verdict Verdict
		score   int
	}{
		"clean":             {rep: report(), verdict: VerdictReady, score: 100},
		"critical caps":     {rep: report(critical), verdict: VerdictNotReady, score: 39},
		"high caps":         {rep: report(high), verdict: VerdictNeedsWork, score: 69},
		"review is half":    {rep: report(review), verdict: VerdictReady, score: 99},
		"200 small ones":    {rep: report(many...), verdict: VerdictReady, score: 98},
		"file unreadable":   {rep: report(), change: func(r *Report) { r.Coverage.Unreadable = []Unreadable{{}} }, verdict: VerdictIncomplete, score: 100},
		"nothing to read":   {rep: report(), change: func(r *Report) { r.Coverage = Coverage{} }, verdict: VerdictIncomplete, score: 0},
		"interrupted":       {rep: report(), change: func(r *Report) { r.Interrupted = true }, verdict: VerdictIncomplete, score: 100},
		"check was skipped": {rep: report(), change: func(r *Report) { r.Checks[0].Status = StatusSkipped }, verdict: VerdictIncomplete, score: 100},
		"check failed":      {rep: report(), change: func(r *Report) { r.Checks[0].Status = StatusError }, verdict: VerdictIncomplete, score: 100},
	} {
		if tc.change != nil {
			tc.change(tc.rep)
		}
		if got := ComputeReadiness(tc.rep); got.Verdict != tc.verdict || got.Score != tc.score {
			t.Errorf("%s: %d %s, want %d %s", name, got.Score, got.Verdict, tc.score, tc.verdict)
		}
	}
}

func TestGate(t *testing.T) {
	high := finding(SeverityHigh, CategoryVuln, ConfidenceConfirmed, "a")
	review := finding(SeverityHigh, CategoryVuln, ConfidenceReview, "b")
	if g := EvaluateGate(report(high, review), true, SeverityHigh, true); g.Passed || g.Blocking != 1 || g.Review != 1 {
		t.Errorf("%+v", g)
	}
	if g := EvaluateGate(report(high), true, SeverityCritical, true); !g.Passed {
		t.Errorf("%+v", g)
	}
	r := report()
	r.Checks[0].Status = StatusError
	if g := EvaluateGate(r, true, SeverityHigh, true); g.Passed {
		t.Error("the gate passed although a check failed to run")
	}
	high.Unfixed = true
	if EvaluateGate(report(high), true, SeverityHigh, true).Passed || !EvaluateGate(report(high), true, SeverityHigh, false).Passed {
		t.Error("--fail-on-unfixed is not respected")
	}
}

func TestBaselineAndSuppressions(t *testing.T) {
	a := finding(SeverityHigh, CategoryVuln, ConfidenceConfirmed, "a")
	first := report(a)
	first.Finish()
	known := map[string]bool{first.Findings[0].Fingerprint: true}
	second := report(a, a, finding(SeverityHigh, CategoryVuln, ConfidenceConfirmed, "b"))
	second.Finish()
	second.ApplyBaseline(known)
	if second.NewCount() != 2 {
		t.Errorf("%d new findings, want 2: the second copy and b", second.NewCount())
	}

	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := report(a, finding(SeverityHigh, CategoryVuln, ConfidenceConfirmed, "@s/b"), finding(SeverityLow, CategoryUpkeep, ConfidenceConfirmed, "c"))
	r.Finish()
	expired, unused := r.ApplySuppressions([]Suppression{
		{Rule: "vuln.*", URL: "@s/*"},
		{Rule: "vuln.x", URL: "a@1.0.0"},
		{Rule: "upkeep.x", Until: now.Add(-time.Hour)},
		{Rule: "vuln.x", URL: "gone"},
	}, now)
	if len(expired) != 1 || len(unused) != 1 || unused[0].URL != "gone" || len(r.Findings) != 1 || r.Findings[0].RuleID != "upkeep.x" || len(r.Accepted) != 2 {
		t.Errorf("expired=%v findings=%v accepted=%v", expired, r.Findings, r.Accepted)
	}
}

func TestClean(t *testing.T) {
	if got := Clean("a\x1b[31m\n b\u202e\u200bc"); got != "a[31m bc" {
		t.Errorf("%q", got)
	}
}
