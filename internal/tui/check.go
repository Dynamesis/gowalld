package tui

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Dynamesis/gowalld/internal/firewall"
	"github.com/Dynamesis/gowalld/internal/service"
)

// checkModel is the screen behind `c`: the TUI's `gowalld check`.
type checkModel struct {
	port, from textinput.Model
	results    []service.CheckResult
	err        error
}

type checkDoneMsg struct {
	port, from string // the question asked, to drop answers that arrive late
	results    []service.CheckResult
	err        error
}

// newCheck prefills the port from rule when it names exactly one.
func newCheck(rule firewall.Rule) checkModel {
	port := textinput.New()
	port.Placeholder = "6379 or 53/udp"
	port.CharLimit = 16
	port.Width = 30
	from := textinput.New()
	from.Placeholder = "source IPs: a,b"
	from.CharLimit = 512
	from.Width = 40

	c := checkModel{port: port, from: from}
	if _, err := strconv.Atoi(rule.Port); err == nil {
		c.port.SetValue(targetLabel(rule))
		c.from.Focus()
	} else {
		c.port.Focus()
	}
	return c
}

func (m Model) handleCheckKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "esc":
		m.state = viewList
		return m, nil
	case "tab", "shift+tab", "up", "down":
		return m, m.check.switchField()
	case "enter":
		if m.check.port.Focused() {
			return m, m.check.switchField()
		}
		return m, runCheckCmd(m.ctx, m.svc, m.check.port.Value(), m.check.from.Value())
	}
	before := m.check.port.Value() + "|" + m.check.from.Value()
	var cmd tea.Cmd
	if m.check.port.Focused() {
		m.check.port, cmd = m.check.port.Update(msg)
	} else {
		m.check.from, cmd = m.check.from.Update(msg)
	}
	if m.check.port.Value()+"|"+m.check.from.Value() != before {
		m.check.results, m.check.err = nil, nil
	}
	return m, cmd
}

func (c *checkModel) switchField() tea.Cmd {
	if c.port.Focused() {
		c.port.Blur()
		return c.from.Focus()
	}
	c.from.Blur()
	return c.port.Focus()
}

func runCheckCmd(ctx context.Context, svc *service.Service, port, from string) tea.Cmd {
	return func() tea.Msg {
		results, err := svc.Check(ctx, "", port, from)
		return checkDoneMsg{port: port, from: from, results: results, err: err}
	}
}

func (c checkModel) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Check access") + "\n\n")
	b.WriteString(formLabelStyle.Render("Port:") + " " + c.port.View() + "\n")
	b.WriteString(formLabelStyle.Render("From:") + " " + c.from.View() + "\n")

	if c.err != nil {
		b.WriteString("\n" + errorStyle.Render("Error: "+c.err.Error()) + "\n")
	}
	var unchecked []string
	for _, r := range c.results {
		result := errorStyle.Render("blocked")
		if r.Action == firewall.Allow {
			result = okStyle.Render("allowed")
		}
		fmt.Fprintf(&b, "\n%s  %d/%s  %s\n  %s\n", r.From, r.Port, r.Protocol, result, dimStyle.Render(r.Reason))
		for _, u := range r.Unchecked {
			if !slices.Contains(unchecked, u) {
				unchecked = append(unchecked, u)
			}
		}
	}
	if len(unchecked) > 0 {
		b.WriteString("\n" + warnStyle.Render("Not evaluated, so the result may be wrong:") + "\n  " + strings.Join(unchecked, "\n  ") + "\n")
	}

	b.WriteString("\n" + helpStyle.Render("enter: check  •  tab: switch field  •  esc: back"))
	return b.String()
}
