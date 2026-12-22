package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/advisory"
	"github.com/Aycan214/packgo/internal/deps"
	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/lists"
	"github.com/Aycan214/packgo/internal/reach"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/usage"
)

func (r *run) vulns() {
	for _, pkg := range r.packages() {
		var exploited, rest []*advisory.Vuln
		for _, v := range r.Facts.Vulns[facts.Query(pkg)] {
			switch {
			case v.Malware:
			case v.KEV:
				exploited = append(exploited, v)
			default:
				rest = append(rest, v)
			}
		}
		r.vuln("vuln.exploited", pkg, exploited)
		r.vuln("vuln.known", pkg, rest)
	}
}

// judged is a vulnerability with the severity it has in this project.
type judged struct {
	v          *advisory.Vuln
	base, sev  scanner.Severity
	reasons    []string
	answer     reach.Answer
	confidence scanner.Confidence
}

// vuln reports all vulnerabilities of one package version together, because
// one step fixes them. The worst one gives the severity.
func (r *run) vuln(id string, pkg *inventory.Package, vs []*advisory.Vuln) {
	if len(vs) == 0 {
		return
	}
	var js []judged
	for _, v := range vs {
		js = append(js, r.judge(pkg, v, r.answer(pkg, v)))
	}
	sortJudged(js)
	worst := js[0]
	var ids []string
	for _, j := range js {
		ids = append(ids, j.v.ID)
	}
	slices.Sort(ids)
	f := r.found(id, pkg, ids...)
	fill(&f, js)
	if r.guessed(pkg) && f.Confidence == scanner.ConfidenceConfirmed {
		f.Confidence = scanner.ConfidenceLikely
	}
	f.Unfixed = !slices.ContainsFunc(vs, func(v *advisory.Vuln) bool { return v.Fixed != "" })
	f.Places = append(f.Places, worst.answer.Places...)
	if safe := r.Facts.Safe[facts.Query(pkg)]; safe != "" && !f.Unfixed {
		f.Remediation = i18n.Tf("Move to %s, the nearest version that fixes what can be fixed.", safe)
	} else if f.Unfixed {
		f.Remediation = i18n.T("There is no fixed version yet. Check whether the vulnerable part is used, or replace the package.")
	}
	r.add(f)
}

func sortJudged(js []judged) {
	slices.SortStableFunc(js, func(a, b judged) int {
		return cmp.Or(cmp.Compare(b.sev, a.sev), cmp.Compare(b.v.EPSS, a.v.EPSS), cmp.Compare(a.v.ID, b.v.ID))
	})
}

// fill writes a sorted list of vulnerabilities into a finding.
func fill(f *scanner.Finding, js []judged) {
	worst := js[0]
	f.Severity, f.Confidence = worst.sev, worst.confidence
	f.Priority = &scanner.Priority{Base: worst.base, Final: worst.sev, Reasons: worst.reasons}
	title := scanner.Clean(worst.v.Summary)
	if title == "" {
		title = firstSentence(worst.v.Details)
	}
	number := worst.v.ID
	if c := worst.v.CVEs(); len(c) > 0 {
		number = c[0]
	}
	f.Evidence = fmt.Sprintf("%s (%s)", title, number)
	if len(js) > 1 {
		f.Evidence = i18n.Tf("%s (%s) and %d more", title, number, len(js)-1)
	}
	for _, j := range js {
		f.Advisories = append(f.Advisories, scanner.Advisory{
			ID: j.v.ID, Aliases: j.v.Aliases, Summary: scanner.Clean(cmp.Or(j.v.Summary, firstSentence(j.v.Details))), Severity: j.sev, CVSS: j.v.CVSS,
			Fixed: j.v.Fixed, EPSS: j.v.EPSS, KEV: j.v.KEV, URL: address(j.v.ID), Reach: string(j.answer.Level),
		})
	}
	f.References = append([]string{address(worst.v.ID)}, f.References...)
}

func address(id string) string {
	switch {
	case strings.HasPrefix(id, "GHSA-"):
		return "https://github.com/advisories/" + id
	case strings.HasPrefix(id, "GO-"):
		return "https://pkg.go.dev/vuln/" + id
	}
	return "https://osv.dev/vulnerability/" + id
}

func firstSentence(s string) string {
	s = scanner.Clean(s)
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i]
	}
	if len([]rune(s)) > 160 {
		s = string([]rune(s)[:157]) + "..."
	}
	return s
}

// answer asks how close the project's Go code gets to a vulnerability. The
// module that gets closest counts.
func (r *run) answer(pkg *inventory.Package, v *advisory.Vuln) reach.Answer {
	var best *reach.Answer
	for _, d := range r.Graph.Direct(pkg) {
		g := r.Reach[d.Manifest]
		if g == nil {
			continue
		}
		// Replaced modules keep their import paths.
		a := g.Ask(d.Dep.Name, v.Imports)
		if best == nil || reach.Closer(a, *best) {
			best = &a
		}
	}
	if best == nil {
		return reach.Answer{Level: reach.Unknown}
	}
	return *best
}

// judge gives a vulnerability its severity in this project. Every reason is
// part of the report.
func (r *run) judge(pkg *inventory.Package, v *advisory.Vuln, a reach.Answer) judged {
	j := judged{v: v, base: v.Severity, answer: a, confidence: scanner.ConfidenceConfirmed}
	if !v.Rated {
		j.base = medium
		j.reasons = append(j.reasons, i18n.T("nobody published a severity, so it counts as medium"))
	}
	j.sev = j.base
	step := func(n int, reason string) {
		j.sev = max(info, min(critical, j.sev+scanner.Severity(n)))
		j.reasons = append(j.reasons, reason)
	}
	if v.KEV {
		j.sev = critical
		j.reasons = append(j.reasons, i18n.T("attackers use it, says CISA"))
	}
	if v.EPSS >= 0.5 && !v.KEV {
		step(1, i18n.Tf("%.0f%% probability of an attack in the next 30 days (EPSS)", v.EPSS*100))
	}
	switch a.Level {
	case reach.NotImported:
		j.sev = info
		j.reasons = append(j.reasons, i18n.T("no build of this project contains the vulnerable package"))
		return j
	case reach.NotNamed:
		if j.sev > low && !v.KEV {
			step(max(-2, int(low-j.sev)), i18n.T("the package is built in, but nothing in the build names the vulnerable functions"))
		}
	case reach.Called:
		where := ""
		if len(a.Places) > 0 {
			where = a.Places[0].String()
		}
		if a.Symbol == "" {
			j.reasons = append(j.reasons, i18n.Tf("your code imports the vulnerable package in %s", where))
		} else {
			j.reasons = append(j.reasons, i18n.Tf("your code uses %s in %s", a.Symbol, where))
		}
		if !a.Sure {
			j.confidence = scanner.ConfidenceLikely
		}
	case reach.Referenced:
		if a.Symbol != "" {
			j.reasons = append(j.reasons, i18n.Tf("%s, which is part of your build, uses %s", a.Via, a.Symbol))
		}
		j.confidence = scanner.ConfidenceLikely
	}
	if pkg == nil {
		return j
	}
	if v.KEV {
		return j
	}
	switch {
	case a.TestsOnly || r.scope(pkg) == development:
		step(-1, i18n.T("only used during development"))
	case r.buildOnly(pkg):
		step(-1, i18n.T("only tools that build the project bring it along, so it is not part of what you ship"))
	case r.unusedDirect(pkg):
		step(-1, i18n.T("the project doesn't use the package"))
	}
	return j
}

// buildOnly: the package is declared for production, but only below tools
// such as react-scripts that the code itself never imports.
func (r *run) buildOnly(pkg *inventory.Package) bool {
	if pkg.Ecosystem != inventory.NPM {
		return false
	}
	roots := r.Graph.Roots(pkg)
	return len(roots) > 0 && !slices.ContainsFunc(roots, func(root *inventory.Package) bool {
		return slices.ContainsFunc(r.Graph.Direct(root), func(d deps.Direct) bool {
			if d.Dep.Group == inventory.Dev {
				return false
			}
			u := r.NPM[d.Manifest]
			return !lists.BuildTool(d.Dep.Real) || u == nil || u.Uses[d.Dep.Name] == nil || len(u.Uses[d.Dep.Name].Code) > 0
		})
	})
}

// unusedDirect: every declaration of the package is unused, and no other
// package needs it.
func (r *run) unusedDirect(pkg *inventory.Package) bool {
	ds := r.Graph.Direct(pkg)
	if r.Facts.Few && r.Facts.Errors[facts.Advice] != nil && r.Facts.NPM[pkg.ID()] == nil {
		return false // who else needs it is not known
	}
	return len(ds) > 0 && len(r.Graph.Parents(pkg)) == 0 && !slices.ContainsFunc(ds, func(d deps.Direct) bool {
		if pkg.Ecosystem != inventory.NPM {
			return true
		}
		u := r.NPM[d.Manifest]
		return u == nil || u.Uses[d.Dep.Name] == nil || u.Uses[d.Dep.Name].Verdict != usage.Unused
	})
}

// goVersions reports the vulnerabilities of the standard library, one
// finding per module.
func (r *run) goVersions() {
	for _, m := range r.Project.Manifests {
		v, ok := r.GoVersions[m]
		if !ok || len(v.Vulns) == 0 {
			continue
		}
		var js []judged
		fixed := ""
		for _, x := range v.Vulns {
			a := reach.Answer{}
			if g := r.Reach[m]; g != nil {
				a = g.Ask("stdlib", x.Imports)
			}
			j := r.judge(nil, x, a)
			js = append(js, j)
			if x.Fixed != "" && j.sev > info && (fixed == "" || versionLess(fixed, x.Fixed)) {
				fixed = x.Fixed
			}
		}
		sortJudged(js)
		f := scanner.NewFinding(rule("vuln.go-version"), v.At, m.Dir)
		f.Title += ": Go " + v.Version
		fill(&f, js)
		f.Package = &scanner.PackageRef{Ecosystem: "Go", Name: "stdlib", Version: v.Version, Scope: "production", Direct: true}
		f.Places = js[0].answer.Places
		if f.Confidence == scanner.ConfidenceConfirmed {
			f.Confidence = scanner.ConfidenceLikely
		}
		if !v.Exact {
			// go.mod names the oldest version that may build the module; the
			// one that does is often newer.
			f.Confidence = scanner.ConfidenceReview
			f.Priority.Reasons = append(f.Priority.Reasons, i18n.T("go.mod only names the oldest Go version allowed; your builds may use a newer one"))
			f.Severity, f.Priority.Final = scanner.SeverityInfo, scanner.SeverityInfo
		}
		if fixed != "" {
			f.Remediation = i18n.Tf("Build with Go %s or newer: raise the go or toolchain line in go.mod, and the Go version in CI and in Dockerfiles.", fixed)
			f.Fix = fixCommand(false, "go get toolchain@go%s", fixed)
		}
		r.add(f)
	}
}

func versionLess(a, b string) bool {
	return compareGo("v"+a, "v"+b) < 0
}
