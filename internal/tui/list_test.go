package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

var listRules = []firewall.Rule{
	{ID: "a", Action: firewall.Allow, Port: "8080", Protocol: firewall.TCP, Zone: "public"},
	{ID: "b", Action: firewall.Deny, Port: "23", Protocol: firewall.TCP, Zone: "public"},
	{ID: "c", Action: firewall.Allow, ServiceName: "ssh", Source: "10.0.0.1", Zone: "public"},
	{ID: "d", Action: firewall.Allow, Port: "6379", Protocol: firewall.TCP, Source: "10.0.0.2", Zone: "public"},
}

func ids(rules []firewall.Rule) string {
	var b strings.Builder
	for _, r := range rules {
		b.WriteString(r.ID)
	}
	return b.String()
}

func press(m tea.Model, keys ...string) Model {
	for _, k := range keys {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "right":
			msg = tea.KeyMsg{Type: tea.KeyRight}
		case "left":
			msg = tea.KeyMsg{Type: tea.KeyLeft}
		}
		m, _ = m.Update(msg)
	}
	return m.(Model)
}

func loaded() Model {
	m, _ := New(nil, nil, false).Update(rulesLoadedMsg{rules: listRules})
	return m.(Model)
}

func TestListFilter(t *testing.T) {
	m := press(loaded(), "/", "a", "l", "l", "o", "w", " ", "1", "0", ".")
	if got := ids(m.visible); got != "cd" {
		t.Fatalf("visible = %q, want cd", got)
	}
	// While typing, command keys are text, not actions.
	if m = press(m, "q"); m.state != viewList || ids(m.visible) != "" {
		t.Fatalf("state = %v, visible = %q", m.state, ids(m.visible))
	}
	if m = press(m, "esc"); ids(m.visible) != "abcd" {
		t.Fatalf("after esc visible = %q", ids(m.visible))
	}
}

// Actions must target the row on screen, not the same position in the full list.
func TestSelectedRuleFollowsFilterAndSort(t *testing.T) {
	m := press(loaded(), "/", "6", "3", "7", "9", "enter", "d")
	if m.state != viewConfirmDelete || m.deleteTarget.ID != "d" {
		t.Fatalf("deleteTarget = %+v", m.deleteTarget)
	}
}

func TestListSort(t *testing.T) {
	m := press(loaded(), "s") // action
	if got := ids(m.visible); got != "acdb" {
		t.Errorf("by action = %q, want acdb", got)
	}
	m = press(m, "s") // target: ports numerically, then services
	if got := ids(m.visible); got != "bdac" {
		t.Errorf("by target = %q, want bdac", got)
	}
	if got := ids(press(m, "S").visible); got != "cadb" {
		t.Errorf("reversed = %q, want cadb", got)
	}
}

func TestFormActionSwitches(t *testing.T) {
	m := press(loaded(), "a")
	action := func() string { return m.form.inputs[fieldAction].Value() }
	if m = press(m, "right"); action() != "deny" {
		t.Errorf("after right = %q, want deny", action())
	}
	if m = press(m, " "); action() != "reject" {
		t.Errorf("after space = %q, want reject", action())
	}
	if m = press(m, "right"); action() != "allow" {
		t.Errorf("wrap = %q, want allow", action())
	}
	if m = press(m, "left", "x"); action() != "reject" {
		t.Errorf("after left and typing = %q, want reject", action())
	}
}
