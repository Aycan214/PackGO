package scanner

import (
	"math"

	"github.com/Aycan214/packgo/internal/i18n"
)

// Category groups rules for the readiness score.
type Category string

const (
	CategoryMalware  Category = "malware"
	CategoryVuln     Category = "vuln"
	CategorySupply   Category = "supply"
	CategoryUpkeep   Category = "upkeep"
	CategoryHygiene  Category = "hygiene"
	CategoryLockfile Category = "lockfile"
	CategoryLicense  Category = "license"
)

// AllCategories lists categories in display order.
var AllCategories = []Category{CategoryMalware, CategoryVuln, CategorySupply, CategoryUpkeep, CategoryHygiene, CategoryLockfile, CategoryLicense}

// Label is the human-readable category name.
func (c Category) Label() string { return i18n.T(categoryName[c]) }

// Name is the untranslated category name.
func (c Category) Name() string { return categoryName[c] }

var categoryName = map[Category]string{
	CategoryMalware:  "Malicious packages",
	CategoryVuln:     "Known vulnerabilities",
	CategorySupply:   "Supply chain",
	CategoryUpkeep:   "Upkeep",
	CategoryHygiene:  "Unused & misplaced",
	CategoryLockfile: "Lock files",
	CategoryLicense:  "Licenses",
}

// Weights are normalised over the categories that were checked.
var categoryWeight = map[Category]float64{
	CategoryMalware:  0.25,
	CategoryVuln:     0.25,
	CategorySupply:   0.15,
	CategoryUpkeep:   0.13,
	CategoryHygiene:  0.12,
	CategoryLockfile: 0.05,
	CategoryLicense:  0.05,
}

// maxSmall limits what all findings of one low rule cost together, so that a
// big project doesn't lose everything to small things.
const maxSmall = 15

var severityPenalty = map[Severity]int{
	SeverityCritical: 40,
	SeverityHigh:     20,
	SeverityMedium:   8,
	SeverityLow:      3,
	SeverityInfo:     0,
}

// Verdict is the go/no-go answer of a readiness assessment.
type Verdict string

const (
	VerdictReady      Verdict = "ready"
	VerdictNeedsWork  Verdict = "needs-work"
	VerdictNotReady   Verdict = "not-ready"
	VerdictIncomplete Verdict = "incomplete"
)

// Label is the uppercase verdict shown in reports.
func (v Verdict) Label() string {
	switch v {
	case VerdictReady:
		return i18n.T("READY")
	case VerdictNeedsWork:
		return i18n.T("NEEDS WORK")
	case VerdictNotReady:
		return i18n.T("NOT READY")
	default:
		return i18n.T("INCOMPLETE")
	}
}

// CategoryScore is the score of one category.
type CategoryScore struct {
	Category Category `json:"category"`
	Label    string   `json:"label"`
	Score    int      `json:"score"`
	Findings int      `json:"findings"`
}

// Readiness is the deploy readiness assessment of a report.
type Readiness struct {
	Score      int             `json:"score"`
	Verdict    Verdict         `json:"verdict"`
	Reason     string          `json:"reason"`
	Categories []CategoryScore `json:"categories"`
}

// ComputeReadiness scores a report from 0 to 100, with the family's formula:
// each category starts at 100 and loses points per finding by severity, the
// total is the weighted average, a critical finding caps it at 39 and a high
// one at 69, and a finding that needs review costs half and caps nothing.
//
// It never says "ready" about something it did not see: a file that could not
// be read or a check that did not run makes the verdict "incomplete".
func ComputeReadiness(r *Report) Readiness {
	present := make(map[Category]bool)
	for _, c := range r.Checks {
		if c.Status == StatusOK || c.Status == StatusError {
			present[c.Category] = true
		}
	}
	penalty := make(map[Category]int)
	small := make(map[string]int)
	count := make(map[Category]int)
	critical, high := 0, 0
	for _, f := range r.Findings {
		present[f.Category] = true
		count[f.Category]++
		p := severityPenalty[f.Severity]
		if f.NeedsReview() {
			p /= 2
		}
		if f.Severity <= SeverityLow {
			p = min(p, maxSmall-small[f.RuleID])
			small[f.RuleID] += p
		}
		penalty[f.Category] += p
		if f.NeedsReview() {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			critical++
		case SeverityHigh:
			high++
		}
	}

	var out Readiness
	var total, weights float64
	for _, cat := range AllCategories {
		if !present[cat] {
			continue
		}
		s := max(0, 100-penalty[cat])
		out.Categories = append(out.Categories, CategoryScore{Category: cat, Label: cat.Label(), Score: s, Findings: count[cat]})
		total += float64(s) * categoryWeight[cat]
		weights += categoryWeight[cat]
	}
	if weights > 0 {
		out.Score = int(math.Round(total / weights))
	}
	if critical > 0 {
		out.Score = min(out.Score, 39)
	} else if high > 0 {
		out.Score = min(out.Score, 69)
	}

	failed, unavailable := len(r.FailedChecks()), len(r.Unavailable())
	switch {
	case r.Interrupted:
		out.Verdict, out.Reason = VerdictIncomplete, i18n.T("the run was interrupted, so the score covers only part of the packages")
	case len(r.Coverage.Manifests) == 0:
		out.Score = 0
		out.Verdict, out.Reason = VerdictIncomplete, i18n.T("no package.json or go.mod was found, so nothing was checked")
	case len(r.Coverage.Unreadable) > 0:
		out.Verdict, out.Reason = VerdictIncomplete, i18n.Tf("%d file(s) could not be read, so the score is not reliable", len(r.Coverage.Unreadable))
	case failed > 0:
		out.Verdict, out.Reason = VerdictIncomplete, i18n.Tf("%d check(s) could not run, so the score is not reliable", failed)
	case critical > 0:
		out.Verdict, out.Reason = VerdictNotReady, i18n.Tf("%d critical issue(s) must be fixed before deploy", critical)
	case unavailable > 0:
		out.Verdict, out.Reason = VerdictIncomplete, i18n.Tf("%d check(s) could not run, so the score is not reliable", unavailable)
	case out.Score < 50:
		out.Verdict, out.Reason = VerdictNotReady, i18n.T("too many issues for a safe deploy")
	case high > 0:
		out.Verdict, out.Reason = VerdictNeedsWork, i18n.Tf("%d high-severity issue(s) should be fixed before deploy", high)
	case out.Score < 80:
		out.Verdict, out.Reason = VerdictNeedsWork, i18n.T("several medium/low issues to clean up")
	case r.Unconfirmed != "":
		out.Verdict, out.Reason = VerdictReady, i18n.T("no blocking issues found by the selected checks, but the plan is not confirmed; see the notes")
	default:
		out.Verdict, out.Reason = VerdictReady, i18n.T("no blocking issues found by the selected checks")
	}
	return out
}
