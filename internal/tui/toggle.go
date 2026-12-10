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

// toggleStep is where the user is in the "enable/disable a port" wizard: a
// question-at-a-time flow, distinct from the full add/edit form, for the
// common "is this port open? flip it" task.
type toggleStep int

const (
	toggleStepPort toggleStep = iota
	toggleStepSource
	toggleStepConfirm
	toggleStepBlocked
)

// portToggleModel walks: ask for a port → look it up against the currently
// loaded rules → if an ALLOW rule already covers it, offer to disable
// (delete) it; otherwise ask for an optional source restriction and offer to
// enable (add) it. A deny/reject rule that covers the port, read from the live
// configuration, makes it BLOCKED instead: flipping an allow rule would not
// change that, so the deny stays for the user to remove with d.
type portToggleModel struct {
	step   toggleStep
	port   textinput.Model
	source textinput.Model

	zone string
	err  error

	parsedPort    string
	parsedProto   firewall.Protocol
	parsedService string
	match         *firewall.Rule // existing ALLOW rule for this port, if any

	through   []string // ports of the service match opens, when asked by port number
	block     firewall.PortBlock
	unchecked bool // some live configuration could not be evaluated
}

type toggleInspectedMsg struct {
	port string // what was asked, to drop answers that arrive late
	in   firewall.Inspection
	err  error
}

func inspectPortCmd(ctx context.Context, svc *service.Service, zone, port string) tea.Cmd {
	return func() tea.Msg {
		// No address: the question is about the port, not about one client.
		in, err := svc.Inspect(ctx, zone, "")
		return toggleInspectedMsg{port: port, in: in, err: err}
	}
}

// inspected moves past the port question once the live rules are known.
func (t *portToggleModel) inspected(rules []firewall.Rule, in firewall.Inspection) {
	if t.match == nil && t.parsedService == "" {
		t.matchService(rules, in.Rules)
	}
	// "53" with only a UDP rule means that rule, not TCP.
	proto := t.parsedProto
	if proto == "" && t.match != nil && len(t.through) == 0 {
		proto = t.match.Protocol
	}
	t.block = firewall.BlockedOn(in, t.parsedPort, proto, t.parsedService)
	t.unchecked = len(in.Unchecked) > 0
	switch {
	case t.block.All != nil:
		t.step = toggleStepBlocked
	case t.match != nil:
		t.step = toggleStepConfirm
	default:
		t.step = toggleStepSource
	}
	t.focusStep()
}

// matchService finds a port opened by a service rule: only the live rules
// carry a service's ports, only the listed ones the rule to delete.
func (t *portToggleModel) matchService(listed, live []firewall.Rule) {
	number, err := strconv.Atoi(t.parsedPort)
	if err != nil {
		return
	}
	for _, l := range live {
		if l.Action != firewall.Allow || l.ServiceName == "" || l.Destination != "" ||
			(t.parsedProto != "" && l.Protocol != t.parsedProto) || !firewall.PortContains(l.Port, number) {
			continue
		}
		for i, r := range listed {
			if r.Action != firewall.Allow || r.ServiceName != l.ServiceName || r.Source != l.Source ||
				(l.Zone != "" && r.Zone != l.Zone) {
				continue
			}
			t.match = &listed[i]
			for _, p := range live {
				spec := p.Port + "/" + string(p.Protocol)
				if p.ServiceName == l.ServiceName && !slices.Contains(t.through, spec) {
					t.through = append(t.through, spec)
				}
			}
			return
		}
	}
}

// notes lists what narrows the OPEN/CLOSED answer.
func (t portToggleModel) notes() string {
	var b strings.Builder
	for _, r := range t.block.Some {
		b.WriteString(warnStyle.Render(fmt.Sprintf("But %s: %s %s", r.Action, targetLabel(r), denySource(r))) + "\n")
	}
	if t.unchecked {
		b.WriteString(dimStyle.Render("Some rules aren't evaluated here; press c in the list to see them.") + "\n")
	}
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

func denySource(r firewall.Rule) string {
	s := "from " + sourceLabel(r)
	if r.Family != "" {
		s += " (" + r.Family + " only)"
	}
	if r.Destination != "" {
		s += " to " + r.Destination
	}
	return s
}

func newPortToggle(zone string) portToggleModel {
	pi := textinput.New()
	pi.Placeholder = "22 or 22/tcp or service name"
	pi.CharLimit = 64
	pi.Width = 30
	pi.Focus()

	si := textinput.New()
	si.Placeholder = "any, or IPs/CIDRs: a,b"
	si.CharLimit = 512
	si.Width = 30
	si.SetValue("any")

	return portToggleModel{step: toggleStepPort, port: pi, source: si, zone: zone}
}

// resolvePort parses the entered port/service and searches rules (the TUI's
// currently loaded rule list) for a matching ALLOW entry, ignoring source so
// "is this port open at all" reads naturally. If more than one ALLOW rule
// matches, the first one found is what a "disable" would remove — a
// documented v1 simplification for hosts with duplicate port rules.
func (t *portToggleModel) resolvePort(rules []firewall.Rule) {
	raw := strings.TrimSpace(t.port.Value())
	port, proto, svc, err := firewall.ParseTarget(raw)
	if err != nil {
		t.err = err
		return
	}
	t.err = nil
	t.parsedPort, t.parsedProto, t.parsedService = port, proto, svc
	t.match = nil

	for i := range rules {
		r := rules[i]
		if r.Action != firewall.Allow {
			continue
		}
		if svc != "" {
			if r.ServiceName == svc {
				t.match = &rules[i]
				return
			}
			continue
		}
		if r.ServiceName == "" && r.Port == port && (proto == "" || r.Protocol == proto) {
			t.match = &rules[i]
			return
		}
	}
}

func (t portToggleModel) summary() string {
	if t.parsedService != "" {
		return t.parsedService
	}
	if t.parsedProto != "" {
		return t.parsedPort + "/" + string(t.parsedProto)
	}
	return t.parsedPort
}

func (t *portToggleModel) focusStep() {
	t.port.Blur()
	t.source.Blur()
	switch t.step {
	case toggleStepPort:
		t.port.Focus()
	case toggleStepSource:
		t.source.Focus()
	}
}

func (t portToggleModel) Update(msg tea.Msg) (portToggleModel, tea.Cmd) {
	var cmd tea.Cmd
	switch t.step {
	case toggleStepPort:
		t.port, cmd = t.port.Update(msg)
	case toggleStepSource:
		t.source, cmd = t.source.Update(msg)
	}
	return t, cmd
}

func (t portToggleModel) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Toggle port") + "\n\n")

	switch t.step {
	case toggleStepPort:
		b.WriteString(formLabelStyle.Render("Port:") + " " + t.port.View() + "\n")
		if t.err != nil {
			b.WriteString("\n" + errorStyle.Render(t.err.Error()) + "\n")
		}
		b.WriteString("\n" + helpStyle.Render("enter: check status  •  esc: cancel"))

	case toggleStepSource:
		b.WriteString(dimStyle.Render(fmt.Sprintf("Port %s is currently CLOSED.", t.summary())) + "\n\n")
		b.WriteString(t.notes())
		b.WriteString(formLabelStyle.Render("Source:") + " " + t.source.View() + "\n")
		b.WriteString("\n" + helpStyle.Render("enter: continue  •  esc: cancel"))

	case toggleStepBlocked:
		b.WriteString(errorStyle.Render(fmt.Sprintf("Port %s is BLOCKED.", t.summary())) + "\n\n")
		r := *t.block.All
		fmt.Fprintf(&b, "By rule: %s %s %s\n", r.Action, targetLabel(r), denySource(r))
		for _, a := range t.block.Except {
			fmt.Fprintf(&b, "Except:  allow %s from %s\n", targetLabel(a), sourceLabel(a))
		}
		b.WriteString("\nAn allow rule won't open it. Remove the deny rule with d in the list.\n")
		b.WriteString("\n" + helpStyle.Render("any key: back"))

	case toggleStepConfirm:
		b.WriteString(t.notes())
		if len(t.through) > 0 {
			b.WriteString(warnStyle.Render(fmt.Sprintf(
				"Port %s is currently OPEN through service %s (allowed from %s).",
				t.summary(), t.match.ServiceName, sourceLabel(*t.match),
			)) + "\n")
			b.WriteString("Disable the whole service? This closes: " + strings.Join(t.through, ", ") + "\n\n")
		} else if t.match != nil {
			b.WriteString(warnStyle.Render(fmt.Sprintf(
				"Port %s is currently OPEN (allowed from %s). Disable it?", t.summary(), sourceLabel(*t.match),
			)) + "\n\n")
		} else {
			source := strings.TrimSpace(t.source.Value())
			if source == "" {
				source = "any"
			}
			b.WriteString(warnStyle.Render(fmt.Sprintf(
				"Port %s is currently CLOSED. Enable it, allowed from %s?", t.summary(), source,
			)) + "\n\n")
		}
		b.WriteString(helpStyle.Render("y: confirm  •  any other key: cancel"))
	}
	return b.String()
}
