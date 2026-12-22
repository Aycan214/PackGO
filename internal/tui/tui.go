// Package tui is the interactive interface shown when packgo is started
// without arguments, for example by double-clicking packgo.exe.
package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/reporter"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/theme"
	"github.com/Aycan214/packgo/internal/version"
)

// CheckFunc checks the project at path and returns the report.
type CheckFunc func(ctx context.Context, path string) (*scanner.Report, error)

// Run shows the form, checks the project the user picks and lets them save reports,
// until they quit.
func Run(ctx context.Context, check CheckFunc) error {
	st := theme.New(nil)
	path := "."
	for ctx.Err() == nil {
		final, err := tea.NewProgram(newForm(path)).Run()
		if err != nil {
			return err
		}
		f := final.(form)
		if !f.submitted {
			return nil
		}
		path = f.path()
		rep, err := check(ctx, path)
		next := after{st: st, width: reporter.TerminalWidth(os.Stdout)}
		if err != nil {
			fmt.Println(st.Error.Render("✗ " + err.Error()))
		} else {
			next.rep = rep
			next.gates = scanner.Gates{Severity: scanner.EvaluateGate(rep, false, scanner.SeverityHigh, true)}
			reporter.RenderTerminal(os.Stdout, st, rep, next.gates, reporter.TerminalOptions{Width: next.width})
		}
		if final, err = tea.NewProgram(next).Run(); err != nil {
			return err
		}
		if final.(after).quit {
			return nil
		}
	}
	return nil
}

type form struct {
	st        theme.Styles
	input     textinput.Model
	width     int
	errMsg    string
	submitted bool
}

func newForm(path string) form {
	st := theme.New(nil)
	ti := textinput.New()
	ti.Prompt, ti.Placeholder = i18n.T("Project : "), i18n.T("folder with a package.json or go.mod")
	ti.SetValue(path)
	ti.CharLimit, ti.Width = 1024, 48
	ti.PromptStyle, ti.TextStyle, ti.PlaceholderStyle = st.Selected, st.Text, st.Muted
	ti.Focus()
	return form{st: st, width: reporter.TerminalWidth(os.Stdout), input: ti}
}

// path accepts what Explorer's "Copy as path" gives: a path in quotes.
func (f form) path() string {
	return strings.Trim(strings.TrimSpace(f.input.Value()), `"'`)
}

func (f form) validate() error {
	if f.path() == "" {
		return errors.New(i18n.T("enter the folder of a project"))
	}
	if _, err := os.Stat(f.path()); err != nil {
		return errors.New(i18n.Tf("%s does not exist on this computer", f.path()))
	}
	return nil
}

func (f form) Init() tea.Cmd { return textinput.Blink }

func (f form) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			f.width = msg.Width
			f.input.Width = max(16, reporter.ClampWidth(f.width, 84, 44)-24)
		}
		return f, nil
	case tea.KeyMsg:
		if msg.Paste {
			// A pasted line break must not submit the form.
			msg.Runes = []rune(strings.NewReplacer("\r", "", "\n", "").Replace(string(msg.Runes)))
			return f.passToInput(msg)
		}
		switch msg.String() {
		case "ctrl+c", "esc":
			return f, tea.Quit
		case "enter":
			if err := f.validate(); err != nil {
				f.errMsg = err.Error()
				return f, nil
			}
			f.submitted = true
			return f, tea.Quit
		}
	}
	return f.passToInput(msg)
}

func (f form) passToInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	f.input, cmd = f.input.Update(msg)
	return f, cmd
}

func (f form) View() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n\n", f.st.Brand.Render("⬡ PACKGO "+version.String()), f.st.Muted.Render(i18n.T("keeps your packages healthy • by Larch Studios")))
	b.WriteString(f.input.View() + "\n")
	if f.errMsg != "" {
		b.WriteString("\n" + f.st.Error.Render("✗ "+f.errMsg) + "\n")
	}
	b.WriteString("\n" + f.st.Hint.Render(i18n.T("Enter: Check  •  Esc: Quit")))
	return "\n" + f.st.Box.Width(reporter.ClampWidth(f.width, 84, 44)).Render(b.String()) + "\n"
}

// after is the menu under a finished report.
type after struct {
	st       theme.Styles
	rep      *scanner.Report // nil when the check failed
	gates    scanner.Gates
	savedMsg string
	errMsg   string
	quit     bool
	width    int
}

func (m after) Init() tea.Cmd { return nil }

func (m after) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
	case tea.KeyMsg:
		switch key := msg.String(); key {
		case "q", "ctrl+c":
			m.quit = true
			return m, tea.Quit
		case "enter", "esc", " ":
			return m, tea.Quit
		case "h", "j", "s":
			if m.rep != nil {
				m.save(map[string]string{"h": "html", "j": "json", "s": "sarif"}[key])
			}
		}
	}
	return m, nil
}

func (m *after) save(format string) {
	name := fmt.Sprintf("packgo-report-%s.%s", time.Now().Format("20060102-150405"), format)
	data, err := reporter.Render(format, m.rep, m.gates)
	if err == nil {
		err = reporter.WriteFile(name, data)
	}
	m.savedMsg, m.errMsg = i18n.Tf("Saved %s", name), ""
	if err != nil {
		m.savedMsg, m.errMsg = "", err.Error()
	}
}

func (m after) View() string {
	sep := m.st.Muted.Render("  •  ")
	line := m.st.Selected.Render(i18n.T("[Enter] Check again"))
	if m.rep != nil {
		line += sep + m.st.Success.Render("[h] HTML  [j] JSON  [s] SARIF")
	}
	line += sep + m.st.Text.Render(i18n.T("[q] Quit"))
	if m.savedMsg != "" {
		line += "\n" + m.st.Success.Render("✓ "+m.savedMsg)
	}
	if m.errMsg != "" {
		line += "\n" + m.st.Error.Render("✗ "+m.errMsg)
	}
	return m.st.Box.Padding(0, 2).Width(reporter.ClampWidth(m.width, 84, 40)).Render(line) + "\n"
}
