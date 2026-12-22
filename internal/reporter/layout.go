package reporter

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/scanner"
)

const defaultTermWidth = 80

// TerminalWidth returns the column width of f, falling back to $COLUMNS or 80.
func TerminalWidth(f *os.File) int {
	if f != nil {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return w
		}
	}
	if cols, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && cols > 0 {
		return cols
	}
	return defaultTermWidth
}

// ClampWidth keeps a box between minW and maxW and never wider than the terminal.
func ClampWidth(termW, maxW, minW int) int {
	w := min(maxW, termW-2)
	return max(w, minW)
}

// FormatDuration prints short durations in ms so fast checks don't show "0s".
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1ms"
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	default:
		return d.Round(10 * time.Millisecond).String()
	}
}

// Truncate shortens s to at most n runes, adding "..." when cut.
func Truncate(s string, n int) string {
	r := []rune(s)
	if n <= 0 {
		return ""
	}
	if len(r) <= n {
		return s
	}
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// ScopeText says what was read.
func ScopeText(rep *scanner.Report) string {
	c := rep.Coverage
	return i18n.Tf("%d package(s), %d of them declared", c.Packages, c.Direct) + " • " + i18n.Tf("%d manifest(s)", len(c.Manifests)) + " • " + i18n.Tf("%d source file(s)", c.SourceFiles)
}

// Notes are remarks about the run itself that a reader should know.
func Notes(rep *scanner.Report) []string {
	var out []string
	c := rep.Coverage
	if rep.Offline {
		out = append(out, i18n.T("Offline: only answers kept from earlier runs were used"))
	}
	for _, u := range c.Unreadable {
		text := u.Path + ": " + i18n.T(u.Reason)
		if u.Fix != "" {
			text += ". " + i18n.T(u.Fix)
		}
		out = append(out, text)
	}
	if n := len(c.Private); n > 0 {
		out = append(out, i18n.Tf("%d package(s) look private, so their names were not sent to any public service and nothing is known about them: %s", n, some(c.Private, 3)))
	}
	if n := len(c.NotFound); n > 0 {
		out = append(out, i18n.Tf("%d package(s) are unknown to the public services, so they were not checked for age or license: %s", n, some(c.NotFound, 3)))
	}
	if n := len(c.Examples); n > 0 {
		out = append(out, i18n.Tf("%d manifest(s) in example and test folders were left out, e.g. %s", n, c.Examples[0]))
	}
	return append(out, rep.Notes...)
}

func some(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:n], ", ") + ", …"
}

// StepTitle says what a step of the plan does.
func StepTitle(s scanner.Step) string {
	switch s.Action {
	case "remove":
		return i18n.Tf("Remove %s", s.Package)
	case "move":
		return i18n.Tf("Move %s to the other dependency list", s.Package)
	case "add":
		return i18n.Tf("Declare %s", s.Package)
	case "upgrade":
		if s.From != "" && s.To != "" {
			return i18n.Tf("Upgrade %s from %s to %s", s.Package, s.From, s.To)
		}
		return i18n.Tf("Upgrade %s", s.Package)
	case "refresh":
		return i18n.Tf("Update %s", s.Package)
	case "override":
		return i18n.Tf("Force newer versions of %s", s.Package)
	case "replace":
		return i18n.Tf("Replace %s", s.Package)
	case "relock":
		if strings.HasSuffix(s.Package, "package.json") {
			return i18n.T("Create the lock file")
		}
		return i18n.Tf("Write %s again", s.Package)
	case "wait":
		return i18n.Tf("Watch %s", s.Package)
	}
	return s.Action + " " + s.Package
}

// waitText says for which packages nothing can be done now, and why.
func waitText(s scanner.Step) string {
	return i18n.Tf("Nothing to do yet for %s: %s", s.Package, s.Why)
}

// StepEffect says what a step brings and how risky it is.
func StepEffect(s scanner.Step) string {
	parts := []string{i18n.Tf("closes %d finding(s)", len(s.Fixes))}
	if s.Removes > 0 {
		parts = append(parts, i18n.Tf("%d package(s) less", s.Removes))
	}
	switch {
	case s.Action != "upgrade" && s.Action != "override":
	case s.Jump == "major":
		parts = append(parts, i18n.T("major version: read its changelog first"))
	case s.Jump != "":
		parts = append(parts, i18n.T("small step"))
	}
	return strings.Join(parts, " • ")
}

// AcceptedWhy says why a finding was accepted and where that is written.
func AcceptedWhy(a scanner.Accepted) string {
	reason := a.Reason
	if reason == "" {
		reason = i18n.T("no reason given")
	}
	return reason + " (.packgo.yml)"
}

// UnavailableGroup is a set of checks that could not run for the same reason.
type UnavailableGroup struct {
	IDs    []string
	Reason string
}

// UnavailableGroups groups the checks that could not run by reason, so
// that one explanation and one fix is shown.
func UnavailableGroups(rep *scanner.Report) []UnavailableGroup {
	var out []UnavailableGroup
	index := map[string]int{}
	for _, c := range rep.Unavailable() {
		i, ok := index[c.Note]
		if !ok {
			i = len(out)
			index[c.Note] = i
			out = append(out, UnavailableGroup{Reason: c.Note})
		}
		out[i].IDs = append(out[i].IDs, c.ID)
	}
	return out
}
