// Package tui is gowalld's interactive mode: a bubbletea app that browses,
// adds, edits, and deletes rules. Every mutation goes through the exact same
// internal/service.Service the CLI commands use — this package is a
// presentation layer only, and never imports internal/firewall backends
// directly, so dry-run/confirmation/lockout-guard behavior can't drift
// between the two front ends.
package tui

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Dynamesis/gowalld/internal/firewall"
	"github.com/Dynamesis/gowalld/internal/service"
)

type viewState int

const (
	viewList viewState = iota
	viewForm
	viewConfirmDelete
	viewPortToggle
	viewConfirmReload
	viewCheck
)

type Model struct {
	ctx context.Context
	svc *service.Service

	dryRun bool

	state  viewState
	table  table.Model
	rules  []firewall.Rule // everything the backend reported
	status *firewall.Status

	form         formModel
	deleteTarget firewall.Rule
	toggle       portToggleModel
	check        checkModel

	message string
	err     error

	visible   []firewall.Rule // rules after filter and sort; what the table shows
	filter    textinput.Model
	filtering bool
	sortBy    int // 0 = backend order, else 1-based column
	sortDesc  bool
}

func New(ctx context.Context, svc *service.Service, dryRun bool) Model {
	t := table.New(table.WithColumns(columns(0, false)), table.WithFocused(true), table.WithHeight(15))
	filter := textinput.New()
	filter.Prompt = "/"
	filter.Placeholder = "type to filter"
	filter.CharLimit = 64
	filter.Width = 40
	return Model{ctx: ctx, svc: svc, dryRun: dryRun, table: t, filter: filter, state: viewList}
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(loadRulesCmd(m.ctx, m.svc), loadStatusCmd(m.ctx, m.svc))
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		h := msg.Height - 8
		if h < 3 {
			h = 3
		}
		m.table.SetHeight(h)
		return m, nil

	case rulesLoadedMsg:
		if msg.err != nil {
			m.err = msg.err
			return m, nil
		}
		m.rules = msg.rules
		m.refresh()
		return m, nil

	case statusLoadedMsg:
		if msg.err == nil {
			m.status = msg.status
		}
		return m, nil

	case actionDoneMsg:
		m.state = viewList
		if msg.err != nil {
			m.err = msg.err
			m.message = ""
			// Reload anyway: a multi-source change can fail part way.
			return m, loadRulesCmd(m.ctx, m.svc)
		}
		m.err = nil
		m.message = msg.verb + " succeeded"
		// Same offer as the CLI: firewalld only, never after a reload itself.
		if msg.verb != "reload" && !m.dryRun && m.svc.Backend() == firewall.Firewalld {
			m.state = viewConfirmReload
		}
		return m, loadRulesCmd(m.ctx, m.svc)

	case checkDoneMsg:
		if msg.port == m.check.port.Value() && msg.from == m.check.from.Value() {
			m.check.results, m.check.err = msg.results, msg.err
		}
		return m, nil

	case toggleInspectedMsg:
		if m.state == viewPortToggle && m.toggle.step == toggleStepPort && msg.port == m.toggle.port.Value() {
			if msg.err != nil {
				m.toggle.err = msg.err
			} else {
				m.toggle.inspected(m.rules, msg.in)
			}
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.state {
	case viewForm:
		return m.handleFormKey(msg)
	case viewConfirmDelete:
		return m.handleConfirmKey(msg)
	case viewPortToggle:
		return m.handlePortToggleKey(msg)
	case viewCheck:
		return m.handleCheckKey(msg)
	case viewConfirmReload:
		m.state = viewList
		if msg.String() == "y" || msg.String() == "Y" {
			return m, reloadCmd(m.ctx, m.svc)
		}
		return m, nil
	default:
		return m.handleListKey(msg)
	}
}

func (m Model) handleListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.filtering {
		return m.handleFilterKey(msg)
	}
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "/":
		m.filtering = true
		return m, m.filter.Focus()
	case "esc":
		m.filter.SetValue("")
		m.refresh()
		return m, nil
	case "s":
		m.sortBy = (m.sortBy + 1) % (len(columnTitles) + 1)
		m.sortDesc = false
		m.refresh()
		return m, nil
	case "S":
		m.sortDesc = !m.sortDesc
		m.refresh()
		return m, nil
	case "a":
		m.form = newForm(m.defaultZone())
		m.state = viewForm
		m.err = nil
		return m, nil
	case "e":
		if r, ok := m.selectedRule(); ok {
			m.form = newEditForm(r)
			m.state = viewForm
			m.err = nil
		}
		return m, nil
	case "d":
		if r, ok := m.selectedRule(); ok {
			m.deleteTarget = r
			m.state = viewConfirmDelete
			m.err = nil
		}
		return m, nil
	case "p":
		m.toggle = newPortToggle(m.defaultZone())
		m.state = viewPortToggle
		m.err = nil
		return m, nil
	case "c":
		rule, _ := m.selectedRule()
		m.check = newCheck(rule)
		m.state = viewCheck
		m.err = nil
		return m, nil
	case "r":
		m.message = ""
		return m, tea.Batch(loadRulesCmd(m.ctx, m.svc), loadStatusCmd(m.ctx, m.svc))
	}
	var cmd tea.Cmd
	m.table, cmd = m.table.Update(msg)
	return m, cmd
}

func (m Model) handleFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "enter": // keep the filter, give the keys back to the list
		m.filtering = false
		m.filter.Blur()
		return m, nil
	case "esc":
		m.filtering = false
		m.filter.Blur()
		m.filter.SetValue("")
	case "up", "down":
		m.table, cmd = m.table.Update(msg)
		return m, cmd
	default:
		m.filter, cmd = m.filter.Update(msg)
	}
	m.refresh()
	m.table.SetCursor(0)
	return m, cmd
}

func (m Model) handleFormKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.state = viewList
		return m, nil
	case "enter":
		if m.form.focus != fieldCount-1 {
			m.form.focusField(m.form.focus + 1)
			return m, nil
		}
		rule, err := m.form.buildRule()
		if err != nil {
			m.err = err
			return m, nil
		}
		m.err = nil
		if m.form.editing {
			return m, editRuleCmd(m.ctx, m.svc, m.form.ref, rule)
		}
		return m, addRuleCmd(m.ctx, m.svc, rule)
	}
	var cmd tea.Cmd
	m.form, cmd = m.form.Update(msg)
	return m, cmd
}

func (m Model) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "y", "Y":
		ref := firewall.RuleRef{ID: m.deleteTarget.ID, Zone: m.deleteTarget.Zone}
		return m, deleteRuleCmd(m.ctx, m.svc, ref)
	default:
		m.state = viewList
		return m, nil
	}
}

func (m Model) handlePortToggleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "esc" {
		m.state = viewList
		return m, nil
	}

	if m.toggle.step == toggleStepBlocked {
		m.state = viewList
		return m, nil
	}

	if m.toggle.step == toggleStepConfirm {
		if msg.String() != "y" && msg.String() != "Y" {
			m.state = viewList
			return m, nil
		}
		m.state = viewList
		if m.toggle.match != nil {
			ref := firewall.RuleRef{ID: m.toggle.match.ID, Zone: m.toggle.match.Zone}
			return m, deleteRuleCmd(m.ctx, m.svc, ref)
		}
		source := strings.TrimSpace(m.toggle.source.Value())
		if strings.EqualFold(source, "any") {
			source = ""
		}
		rule := firewall.Rule{
			Action:      firewall.Allow,
			Direction:   firewall.In,
			Protocol:    m.toggle.parsedProto,
			Port:        m.toggle.parsedPort,
			ServiceName: m.toggle.parsedService,
			Source:      source,
			Zone:        m.toggle.zone,
		}
		return m, addRuleCmd(m.ctx, m.svc, rule)
	}

	if msg.String() == "enter" {
		switch m.toggle.step {
		case toggleStepPort:
			m.toggle.resolvePort(m.rules)
			if m.toggle.err != nil {
				return m, nil
			}
			return m, inspectPortCmd(m.ctx, m.svc, m.toggle.zone, m.toggle.port.Value())
		case toggleStepSource:
			m.toggle.step = toggleStepConfirm
			m.toggle.focusStep()
			return m, nil
		}
	}

	var cmd tea.Cmd
	m.toggle, cmd = m.toggle.Update(msg)
	return m, cmd
}

func (m Model) selectedRule() (firewall.Rule, bool) {
	idx := m.table.Cursor()
	if idx < 0 || idx >= len(m.visible) {
		return firewall.Rule{}, false
	}
	return m.visible[idx], true
}

func (m Model) defaultZone() string {
	if m.status != nil {
		return m.status.ActiveZone
	}
	return ""
}

func (m Model) View() string {
	switch m.state {
	case viewForm:
		if m.err != nil {
			return m.form.View() + "\n" + errorStyle.Render("Error: "+m.err.Error())
		}
		return m.form.View()
	case viewConfirmDelete:
		return warnStyle.Render(fmt.Sprintf(
			"Delete rule: %s %s from %s?", m.deleteTarget.Action, targetLabel(m.deleteTarget), sourceLabel(m.deleteTarget),
		)) + "\n\n" + helpStyle.Render("y: confirm  •  any other key: cancel")
	case viewPortToggle:
		return m.toggle.View()
	case viewCheck:
		return m.check.View()
	case viewConfirmReload:
		return okStyle.Render(m.message) + "\n\n" + warnStyle.Render("Reload firewalld now?") + "\n" +
			dimStyle.Render("The change is already live and saved. A reload drops live-only (non-permanent) rules.") + "\n\n" +
			helpStyle.Render("y: reload  •  any other key: skip")
	default:
		return m.renderList()
	}
}

func (m Model) renderList() string {
	var b strings.Builder
	b.WriteString(m.renderStatusBar() + "\n\n")
	b.WriteString(m.table.View() + "\n\n")
	if m.filtering || m.filter.Value() != "" {
		b.WriteString(m.filter.View() + dimStyle.Render(fmt.Sprintf("  %d of %d rules", len(m.visible), len(m.rules))) + "\n")
	}
	switch {
	case m.err != nil:
		b.WriteString(errorStyle.Render("Error: "+m.err.Error()) + "\n")
	case m.message != "":
		b.WriteString(okStyle.Render(m.message) + "\n")
	}
	b.WriteString(helpStyle.Render("a: add  •  e: edit  •  d: delete  •  p: toggle port  •  c: check access\n/: filter  •  s/S: sort/reverse  •  r: refresh  •  q: quit"))
	return b.String()
}

func (m Model) renderStatusBar() string {
	if m.status == nil {
		return statusBarStyle.Render("gowalld — loading...")
	}
	state := "inactive"
	if m.status.Enabled {
		state = "active"
	}
	text := fmt.Sprintf("gowalld — backend: %s  status: %s", m.status.Backend, state)
	if m.status.ActiveZone != "" {
		text += fmt.Sprintf("  zone: %s", m.status.ActiveZone)
	}
	if m.dryRun {
		text += "  [DRY RUN]"
	}
	return statusBarStyle.Render(text)
}

var (
	columnTitles = []string{"ACTION", "TARGET", "SOURCE", "ZONE", "COMMENT"}
	columnWidths = []int{8, 22, 18, 10, 24}
)

func columns(sortBy int, desc bool) []table.Column {
	cols := make([]table.Column, len(columnTitles))
	for i, title := range columnTitles {
		if i+1 == sortBy {
			if desc {
				title += " ▼"
			} else {
				title += " ▲"
			}
		}
		cols[i] = table.Column{Title: title, Width: columnWidths[i]}
	}
	return cols
}

func ruleRow(r firewall.Rule) table.Row {
	return table.Row{string(r.Action), targetLabel(r), sourceLabel(r), r.Zone, r.Comment}
}

func rulesToRows(rules []firewall.Rule) []table.Row {
	rows := make([]table.Row, len(rules))
	for i, r := range rules {
		rows[i] = ruleRow(r)
	}
	return rows
}

// matchesFilter requires every word of query to appear somewhere in the row.
func matchesFilter(r firewall.Rule, query string) bool {
	text := strings.ToLower(strings.Join(ruleRow(r), " "))
	for _, word := range strings.Fields(strings.ToLower(query)) {
		if !strings.Contains(text, word) {
			return false
		}
	}
	return true
}

// compareColumn orders two rules by a 0-based column. Targets sort ports
// numerically, ahead of named services.
func compareColumn(a, b firewall.Rule, col int) int {
	x, y := ruleRow(a)[col], ruleRow(b)[col]
	if columnTitles[col] == "TARGET" {
		port := func(r firewall.Rule) int {
			first, _, _ := strings.Cut(r.Port, "-")
			if n, err := strconv.Atoi(first); err == nil {
				return n
			}
			return math.MaxInt
		}
		if c := cmp.Compare(port(a), port(b)); c != 0 {
			return c
		}
	}
	return cmp.Compare(strings.ToLower(x), strings.ToLower(y))
}

// refresh rebuilds the table from rules, filter and sort.
func (m *Model) refresh() {
	m.visible = nil
	for _, r := range m.rules {
		if matchesFilter(r, m.filter.Value()) {
			m.visible = append(m.visible, r)
		}
	}
	if m.sortBy > 0 {
		slices.SortStableFunc(m.visible, func(a, b firewall.Rule) int {
			return compareColumn(a, b, m.sortBy-1)
		})
		if m.sortDesc {
			slices.Reverse(m.visible)
		}
	}
	m.table.SetColumns(columns(m.sortBy, m.sortDesc))
	m.table.SetRows(rulesToRows(m.visible))
	// SetRows leaves the cursor at -1 after the table has been empty.
	if m.table.Cursor() < 0 || m.table.Cursor() >= len(m.visible) {
		m.table.SetCursor(0)
	}
}
