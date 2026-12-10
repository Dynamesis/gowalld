package tui

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Dynamesis/gowalld/internal/firewall"
	"github.com/Dynamesis/gowalld/internal/service"
)

type inspectFW struct{ firewall.Firewall }

func (inspectFW) Inspect(context.Context, string, string) (firewall.Inspection, error) {
	return firewall.Inspection{
		Active:    true,
		Default:   firewall.Reject,
		Rules:     []firewall.Rule{{Action: firewall.Deny, Port: "6379", Protocol: firewall.TCP}},
		Unchecked: []string{"direct rules"},
	}, nil
}

func screenModel() Model {
	svc := service.New(inspectFW{}, service.AutoConfirmer{}, nil, service.Options{})
	m := New(context.Background(), svc, false)
	next, _ := m.Update(rulesLoadedMsg{rules: []firewall.Rule{{ID: "a", Action: firewall.Allow, Port: "6379", Protocol: firewall.TCP}}})
	return next.(Model)
}

// run presses enter and delivers whatever the resulting command reports.
func run(t *testing.T, m Model) Model {
	t.Helper()
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatalf("enter ran nothing:\n%s", next.View())
	}
	next, _ = next.Update(cmd())
	return next.(Model)
}

func TestCheckScreen(t *testing.T) {
	m := press(screenModel(), "c")
	if m.state != viewCheck || m.check.port.Value() != "6379/tcp" {
		t.Fatalf("state = %v, port = %q", m.state, m.check.port.Value())
	}
	// The port came from the selected rule, so typing goes to the address.
	m = run(t, press(m, strings.Split("203.0.113.9", "")...))
	view := m.View()
	for _, want := range []string{"203.0.113.9", "blocked", "deny 6379/tcp", "direct rules"} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q:\n%s", want, view)
		}
	}
	// A verdict must not stay on screen once the question has changed.
	if m = press(m, "1"); strings.Contains(m.View(), "blocked") {
		t.Errorf("stale result:\n%s", m.View())
	}
	if m = press(m, "esc"); m.state != viewList {
		t.Errorf("esc left state %v", m.state)
	}
}

func TestCheckScreenShowsErrorAndDropsLateResult(t *testing.T) {
	m := press(screenModel(), "c", "x")
	if m = run(t, m); !strings.Contains(m.View(), "IP addresses") {
		t.Errorf("no error:\n%s", m.View())
	}

	m = press(screenModel(), "c")
	m = press(m, strings.Split("203.0.113.9", "")...)
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	late := cmd()
	next, _ = press(next.(Model), "1").Update(late)
	if strings.Contains(next.View(), "blocked") {
		t.Errorf("late result shown for a changed question:\n%s", next.View())
	}
}

func TestToggleShowsDenyAsBlocked(t *testing.T) {
	m := press(screenModel(), "p")
	m = press(m, strings.Split("6379", "")...)
	m = run(t, m)
	view := m.View()
	for _, want := range []string{"BLOCKED", "deny 6379/tcp"} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "OPEN") {
		t.Errorf("blocked port shown as open:\n%s", view)
	}
	// Nothing to flip: any key goes back and changes nothing.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	if cmd != nil || next.(Model).state != viewList {
		t.Errorf("y on a blocked port: state=%v cmd=%v", next.(Model).state, cmd != nil)
	}
}
