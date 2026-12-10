package tui

import (
	"strings"
	"testing"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

func TestResolvePortFindsExistingAllow(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "a", Action: firewall.Allow, Port: "22", Protocol: firewall.TCP, Source: "10.0.0.0/8"},
		{ID: "b", Action: firewall.Deny, Port: "23"},
	}

	toggle := newPortToggle("public")
	toggle.port.SetValue("22/tcp")
	toggle.resolvePort(rules)

	if toggle.err != nil {
		t.Fatalf("unexpected error: %v", toggle.err)
	}
	if toggle.match == nil || toggle.match.ID != "a" {
		t.Fatalf("expected match on rule a, got %+v", toggle.match)
	}
}

func TestResolvePortIgnoresDenyRule(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "b", Action: firewall.Deny, Port: "23", Protocol: firewall.TCP},
	}

	toggle := newPortToggle("public")
	toggle.port.SetValue("23/tcp")
	toggle.resolvePort(rules)

	if toggle.err != nil {
		t.Fatalf("unexpected error: %v", toggle.err)
	}
	if toggle.match != nil {
		t.Fatalf("expected no match (deny rules don't count as open), got %+v", toggle.match)
	}
}

func TestResolvePortMatchesByServiceName(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "c", Action: firewall.Allow, ServiceName: "OpenSSH"},
	}

	toggle := newPortToggle("public")
	toggle.port.SetValue("OpenSSH")
	toggle.resolvePort(rules)

	if toggle.match == nil || toggle.match.ID != "c" {
		t.Fatalf("expected match on rule c, got %+v", toggle.match)
	}
}

func TestResolvePortNoMatchWhenClosed(t *testing.T) {
	toggle := newPortToggle("public")
	toggle.port.SetValue("9999/tcp")
	toggle.resolvePort(nil)

	if toggle.err != nil {
		t.Fatalf("unexpected error: %v", toggle.err)
	}
	if toggle.match != nil {
		t.Fatalf("expected no match, got %+v", toggle.match)
	}
	if toggle.summary() != "9999/tcp" {
		t.Errorf("summary() = %q, want 9999/tcp", toggle.summary())
	}
}

func TestResolvePortInvalidInput(t *testing.T) {
	toggle := newPortToggle("public")
	toggle.port.SetValue("22/sctp")
	toggle.resolvePort(nil)

	if toggle.err == nil {
		t.Fatal("expected an error for an invalid protocol")
	}
}

// ask runs the port question against listed rules and the live ones.
func ask(port string, listed, live []firewall.Rule) portToggleModel {
	toggle := newPortToggle("public")
	toggle.port.SetValue(port)
	toggle.resolvePort(listed)
	toggle.inspected(listed, firewall.Inspection{Active: true, DenyFirst: true, Zone: "public", Rules: live})
	return toggle
}

func TestToggleFindsPortOpenedByService(t *testing.T) {
	listed := []firewall.Rule{
		{ID: "other", Action: firewall.Allow, ServiceName: "samba", Zone: "home"},
		{ID: "smb", Action: firewall.Allow, ServiceName: "samba", Zone: "public"},
	}
	live := []firewall.Rule{
		{Action: firewall.Allow, ServiceName: "samba", Port: "139", Protocol: firewall.TCP, Zone: "public"},
		{Action: firewall.Allow, ServiceName: "samba", Port: "445", Protocol: firewall.TCP, Zone: "public"},
	}

	got := ask("445", listed, live)
	if got.step != toggleStepConfirm || got.match == nil || got.match.ID != "smb" {
		t.Fatalf("step = %v, match = %+v", got.step, got.match)
	}
	// Removing the service closes more than was asked about; say so.
	for _, want := range []string{"OPEN", "service samba", "139/tcp"} {
		if !strings.Contains(got.View(), want) {
			t.Errorf("view lacks %q:\n%s", want, got.View())
		}
	}

	if got := ask("80", listed, live); got.match != nil || got.step != toggleStepSource {
		t.Errorf("port 80: step = %v, match = %+v", got.step, got.match)
	}
}

func TestToggleBlockedUsesProtocolOfTheOpenRule(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "a", Action: firewall.Allow, Port: "53", Protocol: firewall.UDP},
		{ID: "d", Action: firewall.Deny, Port: "53", Protocol: firewall.UDP},
	}
	if got := ask("53", rules, rules); got.step != toggleStepBlocked {
		t.Errorf("step = %v:\n%s", got.step, got.View())
	}
}
