// Package scanner holds the report model that every Larch tool shares: rules,
// findings, checks, the gate and the readiness score.
package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
)

// Rule describes one kind of issue PackGO can report.
type Rule struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references,omitempty"`
	Category    Category `json:"category"`
	// Equivalents maps another tool to its rule for the same issue.
	Equivalents map[string]string `json:"equivalents,omitempty"`
}

// Finding is a single issue. Fields shared with vulngo and stablgo keep their
// names, so one parser reads the reports of every Larch tool.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Check    string   `json:"check"`
	Category Category `json:"category"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// URL is the file, slash-separated and relative to the project.
	URL         string   `json:"url"`
	Line        int      `json:"line,omitempty"` // 1-based
	Evidence    string   `json:"evidence,omitempty"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references,omitempty"`
	// Fingerprint identifies the finding across runs, for baselines. It does
	// not contain the version, so a patch release doesn't make it new.
	Fingerprint string `json:"fingerprint"`
	// New is true unless the same fingerprint was present in the baseline.
	New        bool       `json:"new"`
	Confidence Confidence `json:"confidence"`

	Package *PackageRef `json:"package,omitempty"`
	// Packages lists the members of a grouped finding.
	Packages   []PackageRef `json:"packages,omitempty"`
	Priority   *Priority    `json:"priority,omitempty"`
	Advisories []Advisory   `json:"advisories,omitempty"`
	// Places are further spots in the code that belong to the finding.
	Places []Place `json:"places,omitempty"`
	Fix    *Fix    `json:"fix,omitempty"`
	// Unfixed: nobody has published a version without the problem yet.
	Unfixed bool `json:"unfixed,omitempty"`
}

// PackageRef names one package version and how it got into the project.
type PackageRef struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	// Scope is "production", "development" or "optional".
	Scope  string `json:"scope,omitempty"`
	Direct bool   `json:"direct"`
	// Path is the chain from the project to the package.
	Path []string `json:"path,omitempty"`
	PURL string   `json:"purl,omitempty"`
	// Detail says what is special about it in a grouped finding.
	Detail string `json:"detail,omitempty"`
}

// ID is "name@version".
func (p PackageRef) ID() string {
	if p.Version == "" {
		return p.Name
	}
	return p.Name + "@" + p.Version
}

// Priority explains where a finding's severity comes from.
type Priority struct {
	Base    Severity `json:"base"`
	Final   Severity `json:"final"`
	Reasons []string `json:"reasons,omitempty"`
}

// Advisory is one published vulnerability.
type Advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity Severity `json:"severity"`
	CVSS     float64  `json:"cvss,omitempty"`
	// Fixed is the lowest version without it, "" if there is none.
	Fixed string `json:"fixed,omitempty"`
	// EPSS is the probability of an attack in the next 30 days, 0 to 1.
	EPSS float64 `json:"epss,omitempty"`
	// KEV: attackers use it, says CISA.
	KEV bool   `json:"kev,omitempty"`
	URL string `json:"url,omitempty"`
	// Reach says whether the project's code gets to it: "called",
	// "imported", "not-imported" or "" when unknown.
	Reach string `json:"reach,omitempty"`
}

// Place is a spot in a file.
type Place struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

// String is file:line.
func (p Place) String() string { return Finding{URL: p.File, Line: p.Line}.Location() }

// Fix is what to do, as something that can be run or applied.
type Fix struct {
	// Autofix is "safe" when packgo fix can do it by itself, "review" when a
	// person has to decide or run something.
	Autofix string `json:"autofix"`
	// Command is what to type; PackGO never runs it.
	Command string `json:"command,omitempty"`
}

// Confidence is how certain a finding is.
type Confidence string

const (
	// ConfidenceConfirmed: read directly from the files or the registry.
	ConfidenceConfirmed Confidence = "confirmed"
	// ConfidenceLikely: static analysis with enough context; usually real.
	ConfidenceLikely Confidence = "likely"
	// ConfidenceReview: PackGO could not see the whole picture. It does not
	// fail the gate, and an agent must not act on it without a person
	// looking first.
	ConfidenceReview Confidence = "review"
)

// NeedsReview reports whether a person should verify the finding first.
func (f Finding) NeedsReview() bool { return f.Confidence == ConfidenceReview }

// NewFinding creates a finding of a rule at a place. key identifies it across
// runs together with the rule, e.g. ecosystem and package name.
func NewFinding(rule Rule, at Place, key ...string) Finding {
	return Finding{
		RuleID:      rule.ID,
		Check:       string(rule.Category),
		Category:    rule.Category,
		Title:       rule.Title,
		Severity:    rule.Severity,
		URL:         at.File,
		Line:        at.Line,
		Description: rule.Description,
		Remediation: rule.Remediation,
		References:  rule.References,
		Fingerprint: fingerprint(append([]string{rule.ID}, key...)...),
		New:         true,
		Confidence:  ConfidenceConfirmed,
	}
}

// Location is file:line.
func (f Finding) Location() string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.URL, f.Line)
	}
	return f.URL
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// distinctFingerprints numbers findings that share a fingerprint. Without it
// a baseline holding one of them would hide a second one added later.
func distinctFingerprints(findings []Finding) {
	seen := map[string]int{}
	for i := range findings {
		fp := findings[i].Fingerprint
		seen[fp]++
		if n := seen[fp]; n > 1 {
			findings[i].Fingerprint = fingerprint(fp, fmt.Sprint(n))
		}
	}
}

const maxEvidenceRunes = 400

// Clean makes text from a project or a registry safe to print in a terminal
// or report: it drops control characters (ANSI escapes could rewrite the
// terminal) and bidi overrides, collapses whitespace and limits the length.
func Clean(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if runes := []rune(out); len(runes) > maxEvidenceRunes {
		out = string(runes[:maxEvidenceRunes-3]) + "..."
	}
	return out
}
