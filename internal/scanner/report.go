package scanner

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Aycan214/packgo/internal/i18n"
)

// CheckStatus is the outcome of running one check.
type CheckStatus string

const (
	StatusOK    CheckStatus = "ok"
	StatusError CheckStatus = "error"
	// StatusNotApplicable: it ran and there was nothing for it to check.
	StatusNotApplicable CheckStatus = "n/a"
	// StatusSkipped: it could not run; Note says why. The verdict is then
	// "incomplete".
	StatusSkipped CheckStatus = "skipped"
)

// CheckResult summarizes one check: the rules of one category.
type CheckResult struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Category   Category    `json:"category"`
	Status     CheckStatus `json:"status"`
	Error      string      `json:"error,omitempty"`
	Note       string      `json:"note,omitempty"`
	Findings   int         `json:"findings"`
	DurationMs int64       `json:"duration_ms"`
}

// Unreadable is a file PackGO had to leave out.
type Unreadable struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Fix    string `json:"fix,omitempty"`
}

// Coverage says what was looked at. It is part of every report, so nothing is
// ever left out silently.
type Coverage struct {
	Manifests   []string     `json:"manifests"`
	Lockfiles   []string     `json:"lockfiles"`
	SourceFiles int          `json:"source_files"`
	Packages    int          `json:"packages"`
	Direct      int          `json:"direct"`
	Unreadable  []Unreadable `json:"unreadable"`
	// Private are packages that were not looked up in public services.
	Private []string `json:"private_packages,omitempty"`
	// Examples are manifests in folders of examples and test data.
	Examples []string `json:"example_manifests,omitempty"`
	// NotFound are packages the public services know nothing about.
	NotFound []string `json:"unknown_to_services,omitempty"`
}

// Source is a public service that was asked.
type Source struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Requests int    `json:"requests"`
	Cached   int    `json:"cached"`
	Error    string `json:"error,omitempty"`
}

// Step is one step of the action plan.
type Step struct {
	// Action is remove, move, add, upgrade, refresh, override, replace, relock
	// or wait.
	Action  string `json:"action"`
	Package string `json:"package"`
	// Packages are all of them, if the step is about several.
	Packages []string `json:"packages,omitempty"`
	// Via is the package that has to change when Package is a transitive one.
	Via  string `json:"via,omitempty"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Jump is patch, minor or major.
	Jump     string   `json:"jump,omitempty"`
	Command  string   `json:"command,omitempty"`
	Manifest string   `json:"manifest,omitempty"`
	Severity Severity `json:"severity"`
	// Fixes are the fingerprints of the findings it closes.
	Fixes []string `json:"fixes"`
	// Removes counts the packages that disappear with it.
	Removes int    `json:"removes,omitempty"`
	Why     string `json:"why"`
	// Note is what to know before running the command.
	Note string `json:"note,omitempty"`
}

// Package is one line of the package list.
type Package struct {
	PackageRef
	// Decision is keep, update, replace, remove or check.
	Decision  string   `json:"decision"`
	Manifest  string   `json:"manifest,omitempty"`
	UsedBy    []string `json:"used_by,omitempty"`
	Latest    string   `json:"latest,omitempty"`
	Published string   `json:"published_at,omitempty"`
	License   string   `json:"license,omitempty"`
	// Added tells when and with which commit it entered the manifest.
	Added string `json:"added,omitempty"`
	// Brings counts the packages that only it brings along.
	Brings int `json:"brings,omitempty"`
}

// Report is the result of a run.
type Report struct {
	Target          string
	StartedAt       time.Time
	FinishedAt      time.Time
	Offline         bool
	Coverage        Coverage
	Packages        []Package
	Plan            []Step
	Sources         []Source
	Checks          []CheckResult
	Findings        []Finding
	Rules           []Rule
	Interrupted     bool
	Accepted        []Accepted
	BaselineApplied bool
	// Notes are remarks about the run.
	Notes []string
	// Unconfirmed says why the plan may name versions that are not the best
	// choice. The findings are complete.
	Unconfirmed string
}

// Accepted is a finding that somebody decided to live with. It doesn't count,
// but it stays in the report with the reason, so the decision can be reviewed.
type Accepted struct {
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	URL      string   `json:"url"`
	Line     int      `json:"line,omitempty"`
	Reason   string   `json:"reason"`
	// Source is where the decision stands: "config".
	Source  string `json:"source"`
	Package string `json:"package,omitempty"`
}

// Location is file:line.
func (a Accepted) Location() string { return Finding{URL: a.URL, Line: a.Line}.Location() }

// Accept takes a finding out of the count.
func (r *Report) Accept(f Finding, reason, source string) {
	r.Accepted = append(r.Accepted, Accepted{RuleID: f.RuleID, Title: f.Title, Severity: f.Severity, URL: f.URL, Line: f.Line, Reason: reason, Source: source, Package: f.name()})
}

// Finish orders the findings (worst first, then by place) and gives every
// one its own fingerprint.
func (r *Report) Finish() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.URL, b.URL), cmp.Compare(a.Line, b.Line), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.name(), b.name()))
	})
	distinctFingerprints(r.Findings)
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(rank(a), rank(b)))
	})
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Check]++
	}
	for i := range r.Checks {
		r.Checks[i].Findings = counts[r.Checks[i].ID]
	}
}

func (f Finding) name() string {
	if f.Package != nil {
		return f.Package.ID()
	}
	return ""
}

// rank puts findings of the same severity in order: sure before unsure,
// production before development, worse categories first.
func rank(f Finding) int {
	n := slices.Index(AllCategories, f.Category)
	if f.NeedsReview() {
		n += 40
	}
	if f.Package != nil && f.Package.Scope == "development" {
		n += 20
	}
	return n
}

// Duration is the wall-clock time the run took.
func (r *Report) Duration() time.Duration {
	if r.FinishedAt.IsZero() {
		return 0
	}
	return r.FinishedAt.Sub(r.StartedAt)
}

// SeverityCounts holds the number of findings per severity.
type SeverityCounts [SeverityCritical + 1]int

// Total returns the number of findings.
func (c SeverityCounts) Total() int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

// Counts tallies findings per severity.
func (r *Report) Counts() SeverityCounts {
	var c SeverityCounts
	for _, f := range r.Findings {
		if f.Severity >= SeverityInfo && f.Severity <= SeverityCritical {
			c[f.Severity]++
		}
	}
	return c
}

// NewCount returns how many findings are not present in the baseline.
func (r *Report) NewCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.New {
			n++
		}
	}
	return n
}

// ToVerify returns how many findings a person should check first.
func (r *Report) ToVerify() int {
	n := 0
	for _, f := range r.Findings {
		if f.NeedsReview() {
			n++
		}
	}
	return n
}

func (r *Report) withStatus(s CheckStatus) []CheckResult {
	var out []CheckResult
	for _, c := range r.Checks {
		if c.Status == s {
			out = append(out, c)
		}
	}
	return out
}

// FailedChecks returns the checks that ended with an error.
func (r *Report) FailedChecks() []CheckResult { return r.withStatus(StatusError) }

// Unavailable lists the checks that could not run.
func (r *Report) Unavailable() []CheckResult { return r.withStatus(StatusSkipped) }

// ApplyBaseline marks findings whose fingerprint appears in known as not new.
func (r *Report) ApplyBaseline(known map[string]bool) {
	if known == nil {
		return
	}
	r.BaselineApplied = true
	for i := range r.Findings {
		r.Findings[i].New = !known[r.Findings[i].Fingerprint]
	}
}

// GateResult is the CI/CD quality gate verdict.
type GateResult struct {
	Enabled   bool     `json:"enabled"`
	Threshold Severity `json:"threshold"`
	Passed    bool     `json:"passed"`
	// Blocking counts findings at or above the threshold (only new ones when a
	// baseline was applied).
	Blocking int `json:"blocking"`
	// Review counts findings at or above the threshold that need a person to
	// verify them; they don't fail the gate.
	Review int    `json:"review"`
	Reason string `json:"reason"`
}

// EvaluateGate decides whether the run passes --fail-on. It fails closed: an
// interrupted run, an unreadable file or a check that could not run never
// passes, because missing results are not proof that a project is safe. With failUnfixed off, findings that nobody
// can fix yet don't count.
func EvaluateGate(r *Report, enabled bool, threshold Severity, failUnfixed bool) GateResult {
	g := GateResult{Enabled: enabled, Threshold: threshold, Passed: true}
	unfixed := 0
	for _, f := range r.Findings {
		if f.Severity >= threshold && (!r.BaselineApplied || f.New) {
			if f.Unfixed && !failUnfixed {
				unfixed++
				continue
			}
			if f.NeedsReview() {
				g.Review++
				continue
			}
			g.Blocking++
		}
	}
	switch {
	case r.Interrupted:
		g.Passed = false
		g.Reason = i18n.T("the run was interrupted; results are incomplete")
	case !enabled:
		g.Reason = i18n.T("no gate configured (use --fail-on)")
	case len(r.FailedChecks()) > 0:
		g.Passed = false
		g.Reason = i18n.Tf("%d check(s) failed to run; results are incomplete", len(r.FailedChecks()))
	case len(r.Coverage.Unreadable) > 0:
		g.Passed = false
		g.Reason = i18n.Tf("%d file(s) could not be read; results are incomplete", len(r.Coverage.Unreadable))
	case len(r.Unavailable()) > 0:
		g.Passed = false
		g.Reason = i18n.Tf("%d check(s) could not run; use --skip for those you want to do without", len(r.Unavailable()))
	case g.Blocking > 0:
		g.Passed = false
		g.Reason = i18n.Tf("%d finding(s) at or above %s", g.Blocking, i18n.T(threshold.String()))
		if r.BaselineApplied {
			g.Reason = i18n.Tf("%d new finding(s) at or above %s", g.Blocking, i18n.T(threshold.String()))
		}
	default:
		g.Reason = i18n.Tf("no findings at or above %s", i18n.T(threshold.String()))
	}
	if g.Review > 0 && enabled {
		g.Reason += i18n.Tf(" (%d more to verify by hand; they don't fail the gate)", g.Review)
	}
	if unfixed > 0 && enabled {
		g.Reason += i18n.Tf(" (%d more have no fix yet; --fail-on-unfixed=false leaves them out)", unfixed)
	}
	return g
}

// Limit is one threshold gate such as --min-coverage, in tensgo's format.
type Limit struct {
	Name   string `json:"name"`
	Limit  string `json:"limit"`
	Actual string `json:"actual"`
	Passed bool   `json:"passed"`
}

// Gates is every pass/fail decision of a run.
type Gates struct {
	Severity GateResult
	Limits   []Limit
}

// Enabled reports whether the user asked for any gate.
func (g Gates) Enabled() bool { return g.Severity.Enabled || len(g.Limits) > 0 }

// Passed reports whether all gates passed.
func (g Gates) Passed() bool {
	return g.Severity.Passed && !slices.ContainsFunc(g.Limits, func(l Limit) bool { return !l.Passed })
}

// Suppression accepts a known finding (from .packgo.yml) so it no longer
// appears, counts in the score or fails the gate.
type Suppression struct {
	// Rule is a rule ID, or a prefix ending in "*" such as "hygiene.*".
	Rule string
	// URL optionally limits it to a file, or to a package by its name. "*"
	// matches anything, including "/".
	URL    string
	Reason string
	// Until makes the suppression expire (zero means it never does).
	Until time.Time
}

func (s Suppression) matches(f Finding) bool {
	if prefix, ok := strings.CutSuffix(s.Rule, "*"); ok {
		if !strings.HasPrefix(f.RuleID, prefix) {
			return false
		}
	} else if f.RuleID != s.Rule {
		return false
	}
	if s.URL == "" || Glob(s.URL, f.URL) {
		return true
	}
	return f.Package != nil && (Glob(s.URL, f.Package.Name) || Glob(s.URL, f.Package.ID()))
}

// Glob matches s against a pattern in which "*" stands for any text.
func Glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// ApplySuppressions removes accepted findings. It returns the suppressions
// past their Until date, which are not applied, and those that match nothing.
func (r *Report) ApplySuppressions(list []Suppression, now time.Time) (expired, unused []Suppression) {
	var active []Suppression
	for _, s := range list {
		if !s.Until.IsZero() && now.After(s.Until) {
			expired = append(expired, s)
			continue
		}
		active = append(active, s)
	}
	removed := map[string]int{}
	used := make([]bool, len(active))
	r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool {
		i := -1
		for j, s := range active {
			if s.matches(f) {
				used[j] = true
				if i < 0 {
					i = j
				}
			}
		}
		if i < 0 {
			return false
		}
		removed[f.Check]++
		r.Accept(f, active[i].Reason, "config")
		return true
	})
	for i := range r.Checks {
		r.Checks[i].Findings -= removed[r.Checks[i].ID]
	}
	for i, s := range active {
		if !used[i] {
			unused = append(unused, s)
		}
	}
	return expired, unused
}
