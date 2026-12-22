package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/theme"
)

// TerminalOptions controls the human-readable report.
type TerminalOptions struct {
	Width int
	// MinSeverity hides less severe findings from the terminal (reports keep all).
	MinSeverity scanner.Severity
	// All prints every finding with its whole explanation. Without it a
	// category shows its worst few.
	All bool
}

// Disclaimer is printed under every report.
const Disclaimer = "PackGO reads manifests, lock files, source code and public databases. It does not run your code, and a package nobody has reported yet can still be harmful."

// reviewNote is shown next to findings that need review.
const reviewNote = "PackGO could not see the whole picture here. Check it by hand first; don't hand it to an agent to fix blindly."

const (
	stepsShown       = 8
	perCategoryShown = 6
)

// RenderTerminal writes the styled report to w.
func RenderTerminal(w io.Writer, st theme.Styles, rep *scanner.Report, gates scanner.Gates, opts TerminalOptions) {
	width := opts.Width
	if width <= 0 {
		width = defaultTermWidth
	}
	boxW := ClampWidth(width, 100, 40)

	counts := rep.Counts()
	findingsText := i18n.Tf("%d finding(s)", counts.Total())
	if n := len(rep.Accepted); n > 0 {
		findingsText += i18n.Tf(" (+%d ignored)", n)
	}
	header := strings.Join([]string{
		st.Brand.Render("PACKGO") + "  " + st.Title.Render(Truncate(rep.Target, boxW-22)),
		st.Muted.Render(ScopeText(rep)),
		st.Muted.Render(findingsText + " • " + FormatDuration(rep.Duration())),
	}, "\n")
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.Box.Width(boxW).Render(header))
	wrap := func(style lipgloss.Style, left int, text string) {
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(left).Width(boxW).Render(style.Render(text)))
	}
	for _, n := range Notes(rep) {
		wrap(st.Muted, 1, n)
	}

	var parts []string
	for _, sev := range scanner.AllSeverities {
		label := fmt.Sprintf("%s %d", sev.Label(), counts[sev])
		if counts[sev] == 0 {
			parts = append(parts, st.Muted.Render(label))
		} else {
			parts = append(parts, st.SeverityText(sev, label))
		}
	}
	fmt.Fprintln(w, " "+strings.Join(parts, st.Muted.Render("  •  ")))
	fmt.Fprintln(w)
	renderReadiness(w, st, scanner.ComputeReadiness(rep), boxW)
	fmt.Fprintln(w)

	renderPlan(w, st, rep, boxW, opts.All)
	renderFindings(w, st, rep, boxW, opts)
	renderChecks(w, st, rep, boxW)
	renderGates(w, st, rep, gates, boxW)
	wrap(st.Hint, 1, i18n.T(Disclaimer))
	fmt.Fprintln(w)
}

// renderPlan lists what to do, the most useful step first. Findings say what
// is wrong; most of them close together.
func renderPlan(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int, all bool) {
	var steps, waiting []scanner.Step
	for _, s := range rep.Plan {
		if s.Action == "wait" {
			waiting = append(waiting, s)
		} else {
			steps = append(steps, s)
		}
	}
	if len(steps)+len(waiting) == 0 {
		return
	}
	fmt.Fprintln(w, " "+st.Title.Render(i18n.T("What to do, most useful first")))
	fmt.Fprintln(w)
	body := st.NewStyle().PaddingLeft(5).Width(boxW)
	for i, s := range steps {
		if i == stepsShown && !all {
			fmt.Fprintln(w, "    "+st.Muted.Render(i18n.Tf("… and %d smaller step(s); --all shows them", len(steps)-i)))
			break
		}
		fmt.Fprintf(w, " %s  %s\n", st.Selected.Render(fmt.Sprintf("%2d", i+1)), st.Title.Render(StepTitle(s)))
		lines := []string{st.Muted.Render(StepEffect(s))}
		if s.Why != "" {
			lines = append(lines, st.Text.Render(s.Why))
		}
		if s.Command != "" {
			lines = append(lines, st.Success.Render(s.Command))
		}
		fmt.Fprintln(w, body.Render(strings.Join(lines, "\n")))
	}
	if len(waiting) > 0 {
		var names []string
		for _, s := range waiting {
			names = append(names, s.Package)
		}
		fmt.Fprintln(w, st.NewStyle().PaddingLeft(5).Width(boxW).Render(st.Muted.Render(i18n.Tf("No fixed version yet: %s", some(names, 6)))))
	}
	fmt.Fprintln(w)
}

func renderFindings(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int, opts TerminalOptions) {
	shown, hidden, cut := 0, 0, 0
	for _, cat := range scanner.AllCategories {
		var list []scanner.Finding
		for _, f := range rep.Findings {
			if f.Category != cat {
				continue
			}
			if f.Severity < opts.MinSeverity {
				hidden++
				continue
			}
			list = append(list, f)
		}
		if len(list) == 0 {
			continue
		}
		fmt.Fprintf(w, " %s %s\n", st.Title.Render(cat.Label()), st.Muted.Render(fmt.Sprint(len(list))))
		for i, f := range list {
			if i == perCategoryShown && !opts.All {
				rest := len(list) - i
				cut += rest
				fmt.Fprintln(w, "    "+st.Muted.Render(i18n.Tf("… and %d more", rest)))
				break
			}
			shown++
			renderFinding(w, st, rep, f, boxW, opts.All)
		}
		fmt.Fprintln(w)
	}
	switch {
	case shown > 0:
	case hidden > 0:
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.T("No issues at or above the selected severity."))+"\n")
	default:
		// A green check mark is only for a run that saw everything.
		msg, style := i18n.T("No issues found."), st.Success
		if scanner.ComputeReadiness(rep).Verdict != scanner.VerdictReady {
			msg, style = i18n.T("No issues found in what was checked."), st.Muted
		} else {
			msg = "✓ " + msg
		}
		fmt.Fprintln(w, " "+style.Render(msg)+"\n")
	}
	if hidden > 0 {
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.Tf("%d lower-severity finding(s) hidden (--min-severity %s); they are still in exported reports.", hidden, opts.MinSeverity))+"\n")
	}
	if cut > 0 {
		fmt.Fprintln(w, " "+st.Muted.Render(i18n.T("--all shows every finding with its explanation; --html report.html makes them searchable."))+"\n")
	}
}

func renderFinding(w io.Writer, st theme.Styles, rep *scanner.Report, f scanner.Finding, boxW int, all bool) {
	meta := st.Muted.Render(f.RuleID)
	if rep.BaselineApplied && f.New {
		meta += " " + st.Selected.Render(i18n.T("NEW"))
	}
	if f.NeedsReview() {
		meta += " " + st.Warning.Render(i18n.T("VERIFY"))
	}
	fmt.Fprintf(w, "  %s %s  %s\n", st.SeverityBadge(f.Severity), st.Text.Render(f.Title), meta)
	lines := []string{}
	if f.Evidence != "" {
		evidence := f.Evidence
		if !all {
			evidence = Truncate(evidence, 2*(boxW-8))
		}
		lines = append(lines, st.Muted.Render(evidence))
	}
	where := f.Location()
	if f.Package != nil && len(f.Package.Path) > 1 {
		where += "  " + i18n.Tf("via %s", strings.Join(f.Package.Path[:len(f.Package.Path)-1], " → "))
	}
	lines = append(lines, st.Muted.Render(where))
	if all {
		lines = append(lines, st.Text.Render(f.Description))
		if f.Priority != nil && len(f.Priority.Reasons) > 0 {
			lines = append(lines, st.Muted.Render(i18n.Tf("Severity: %s", strings.Join(f.Priority.Reasons, "; "))))
		}
		if f.NeedsReview() {
			lines = append(lines, st.Warning.Render(i18n.T("Verify first: "))+st.Text.Render(i18n.T(reviewNote)))
		}
		lines = append(lines, st.Success.Render(i18n.T("Fix: "))+st.Text.Render(f.Remediation))
		if f.Fix != nil && f.Fix.Command != "" {
			lines = append(lines, "  "+st.Selected.Render(f.Fix.Command))
		}
	}
	fmt.Fprintln(w, st.NewStyle().PaddingLeft(6).Width(boxW).Render(strings.Join(lines, "\n")))
}

func renderChecks(w io.Writer, st theme.Styles, rep *scanner.Report, boxW int) {
	var parts []string
	for _, c := range rep.Checks {
		switch c.Status {
		case scanner.StatusOK:
			parts = append(parts, st.Success.Render("✓")+" "+st.Text.Render(c.ID))
		case scanner.StatusError:
			parts = append(parts, st.Error.Render("✗")+" "+st.Text.Render(c.ID))
		case scanner.StatusNotApplicable:
			parts = append(parts, st.Success.Render("✓")+" "+st.Text.Render(c.ID)+st.Muted.Render(i18n.T(" (not applicable)")))
		default:
			parts = append(parts, st.Warning.Render("–")+" "+st.Text.Render(c.ID))
		}
	}
	note := st.NewStyle().PaddingLeft(3).Width(boxW)
	fmt.Fprintln(w, st.NewStyle().PaddingLeft(1).Width(boxW).Render(st.Muted.Render(i18n.T("Checks: "))+strings.Join(parts, "  ")))
	for _, c := range rep.Checks {
		if c.Status == scanner.StatusOK && c.Note != "" {
			fmt.Fprintln(w, note.Render(st.Muted.Render(c.ID+": "+c.Note)))
		}
	}
	for _, c := range rep.FailedChecks() {
		fmt.Fprintln(w, note.Render(st.Error.Render(c.ID+": ")+st.Muted.Render(scanner.Clean(c.Error)+" – "+c.Note)))
	}
	for _, g := range UnavailableGroups(rep) {
		fmt.Fprintln(w, note.Render(st.Warning.Render(strings.Join(g.IDs, ", ")+i18n.T(" could not run: "))+st.Text.Render(g.Reason)))
	}
}

func renderGates(w io.Writer, st theme.Styles, rep *scanner.Report, gates scanner.Gates, boxW int) {
	g := gates.Severity
	if !g.Enabled && !rep.Interrupted {
		return
	}
	badge := st.NewStyle().Bold(true).Foreground(theme.ColorBg).Background(theme.ColorSuccess).Padding(0, 1).Render(i18n.T("PASS"))
	border := theme.ColorSuccess
	if !gates.Passed() {
		badge = st.NewStyle().Bold(true).Foreground(theme.ColorWhite).Background(theme.ColorDanger).Padding(0, 1).Render(i18n.T("FAIL"))
		border = theme.ColorDanger
	}
	label := i18n.T("Quality gate")
	if g.Enabled {
		label = fmt.Sprintf("--fail-on %s", g.Threshold)
	}
	line := fmt.Sprintf("%s  %s: %s", badge, st.Title.Render(label), st.Text.Render(g.Reason))
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(border).Padding(0, 2).Width(boxW).Render(line))
}
