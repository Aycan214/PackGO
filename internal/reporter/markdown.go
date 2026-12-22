package reporter

import (
	"fmt"
	"strings"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/scanner"
)

var severityEmoji = map[scanner.Severity]string{
	scanner.SeverityCritical: "🟥",
	scanner.SeverityHigh:     "🟧",
	scanner.SeverityMedium:   "🟨",
	scanner.SeverityLow:      "🟦",
	scanner.SeverityInfo:     "⬜",
}

var verdictEmoji = map[scanner.Verdict]string{
	scanner.VerdictReady:      "🟢",
	scanner.VerdictNeedsWork:  "🟠",
	scanner.VerdictNotReady:   "🔴",
	scanner.VerdictIncomplete: "⚪",
}

// mdMaxFindings keeps the comment below GitHub's limit of 65,536 characters.
const mdMaxFindings = 60

// RenderMarkdown produces a summary suited to PR comments and GitHub step summaries.
func RenderMarkdown(rep *scanner.Report, gates scanner.Gates) string {
	var b strings.Builder

	status := "✅ " + i18n.T("PASS")
	switch {
	case !gates.Passed():
		status = "❌ " + i18n.T("FAIL")
	case !gates.Enabled():
		status = "ℹ️ " + i18n.T("REPORT")
	}
	fmt.Fprintf(&b, "## %s — %s\n\n", status, i18n.T("PackGO Package Check"))
	fmt.Fprintf(&b, "**%s:** `%s` | %s | `%s`\n\n", i18n.T("Target"), mdCode(rep.Target), ScopeText(rep), FormatDuration(rep.Duration()))
	for _, n := range Notes(rep) {
		fmt.Fprintf(&b, "%s\n\n", mdText(n))
	}
	if g := gates.Severity; g.Enabled {
		fmt.Fprintf(&b, "> `--fail-on %s`: %s\n\n", g.Threshold, mdText(g.Reason))
	} else if !g.Passed {
		fmt.Fprintf(&b, "> %s\n\n", mdText(g.Reason))
	}

	rd := scanner.ComputeReadiness(rep)
	fmt.Fprintf(&b, "### %s: **%d/100** · %s %s\n\n> %s\n\n", i18n.T("Package health"), rd.Score, verdictEmoji[rd.Verdict], rd.Verdict.Label(), mdText(rd.Reason))
	b.WriteString(i18n.T("| Category | Score | Findings |") + "\n| :--- | ---: | ---: |\n")
	for _, c := range rd.Categories {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", c.Label, c.Score, c.Findings)
	}
	b.WriteString("\n")

	counts := rep.Counts()
	b.WriteString(i18n.T("| Critical | High | Medium | Low | Info |") + "\n| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n\n",
		counts[scanner.SeverityCritical], counts[scanner.SeverityHigh], counts[scanner.SeverityMedium],
		counts[scanner.SeverityLow], counts[scanner.SeverityInfo])

	mdPlan(&b, rep)
	if len(rep.Findings) == 0 {
		msg := i18n.T("No issues found.")
		if rd.Verdict != scanner.VerdictReady {
			msg = i18n.T("No issues found in what was checked.")
		}
		b.WriteString(msg + "\n\n")
	} else {
		mdFindings(&b, rep)
	}

	if len(rep.Accepted) > 0 {
		fmt.Fprintf(&b, "<details><summary>%s (%d)</summary>\n\n", i18n.T("Accepted findings"), len(rep.Accepted))
		for _, a := range rep.Accepted {
			fmt.Fprintf(&b, "- %s · `%s` · `%s`: %s\n", mdText(a.Title), a.RuleID, mdCode(a.Location()), mdText(AcceptedWhy(a)))
		}
		b.WriteString("\n</details>\n\n")
	}
	if groups := UnavailableGroups(rep); len(groups) > 0 {
		b.WriteString("### " + i18n.T("Checks that could not run") + "\n\n")
		for _, g := range groups {
			fmt.Fprintf(&b, "- `%s`: %s\n", strings.Join(g.IDs, "`, `"), mdText(g.Reason))
		}
		b.WriteString("\n")
	}
	if failed := rep.FailedChecks(); len(failed) > 0 {
		b.WriteString("### " + i18n.T("Checks that failed to run") + "\n\n")
		for _, c := range failed {
			fmt.Fprintf(&b, "- `%s`: %s. %s\n", c.ID, mdText(scanner.Clean(c.Error)), mdText(c.Note))
		}
		b.WriteString("\n")
	}
	b.WriteString("<sub>" + i18n.T(Disclaimer) + "</sub>\n")
	return b.String()
}

func mdPlan(b *strings.Builder, rep *scanner.Report) {
	if len(rep.Plan) == 0 {
		return
	}
	b.WriteString("### " + i18n.T("What to do, most useful first") + "\n\n")
	n := 0
	for _, s := range rep.Plan {
		if n == 20 {
			fmt.Fprintf(b, "\n%s\n", i18n.Tf("… and %d smaller step(s) in the full report", len(rep.Plan)-n))
			break
		}
		n++
		fmt.Fprintf(b, "%d. **%s** · %s", n, mdText(StepTitle(s)), mdText(StepEffect(s)))
		if s.Why != "" {
			fmt.Fprintf(b, "<br>%s", mdText(s.Why))
		}
		if s.Note != "" {
			fmt.Fprintf(b, "<br>%s", mdText(s.Note))
		}
		if s.Command != "" {
			fmt.Fprintf(b, "<br>`%s`", strings.ReplaceAll(s.Command, "`", "'"))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func mdFindings(b *strings.Builder, rep *scanner.Report) {
	b.WriteString("### " + i18n.T("Findings") + "\n\n" + i18n.T("| Severity | Finding | Location | Rule |") + "\n| :--- | :--- | :--- | :--- |\n")
	list := rep.Findings[:min(len(rep.Findings), mdMaxFindings)]
	for _, f := range list {
		title := mdText(f.Title)
		if rep.BaselineApplied && f.New {
			title += " **(" + i18n.T("NEW") + ")**"
		}
		if f.NeedsReview() {
			title += " ⚠️ *" + i18n.T("VERIFY") + "*"
		}
		fmt.Fprintf(b, "| %s %s | %s | `%s` | `%s` |\n", severityEmoji[f.Severity], f.Severity.Label(), title, mdCode(f.Location()), f.RuleID)
	}
	if n := len(rep.Findings) - len(list); n > 0 {
		fmt.Fprintf(b, "\n%s\n", i18n.Tf("… and %d less severe finding(s) in the full report", n))
	}
	if rep.ToVerify() > 0 {
		b.WriteString("\n> ⚠️ " + i18n.T(ReviewNote) + "\n")
	}
	b.WriteString("\n")
	for _, f := range list[:min(len(list), 30)] {
		fmt.Fprintf(b, "<details><summary>%s %s · <code>%s</code></summary>\n\n", severityEmoji[f.Severity], mdText(f.Title), mdText(f.Location()))
		if f.Evidence != "" {
			fmt.Fprintf(b, "%s\n\n", mdText(f.Evidence))
		}
		fmt.Fprintf(b, "**%s** %s\n\n", i18n.T("How to fix")+":", mdText(f.Remediation))
		if f.Fix != nil && f.Fix.Command != "" {
			fmt.Fprintf(b, "```\n%s\n```\n\n", strings.ReplaceAll(f.Fix.Command, "```", ""))
		}
		b.WriteString("</details>\n")
	}
	b.WriteString("\n")
}

// mdText escapes characters that would break a Markdown table or inject
// HTML, links or mentions: package names and advisories are other people's
// text.
func mdText(s string) string {
	return strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "\n", " ", "[", `\[`, "]", `\]`, "`", "'", "*", `\*`, "@", "@\u2060").Replace(s)
}

// mdCode makes s safe inside a single-backtick code span within a table.
func mdCode(s string) string {
	return strings.NewReplacer("`", "'", "|", `\|`, "\n", " ").Replace(s)
}
