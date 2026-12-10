package firewall

import "testing"

func TestBlockedOn(t *testing.T) {
	allow := Rule{Action: Allow, Port: "6379", Protocol: TCP}
	allowOne := Rule{Action: Allow, Port: "6379", Protocol: TCP, Source: "10.0.0.5"}
	deny := Rule{Action: Deny, Port: "6379", Protocol: TCP}
	denyOne := Rule{Action: Reject, Port: "6000-7000", Protocol: TCP, Source: "10.0.0.9"}

	tests := []struct {
		name         string
		denyFirst    bool
		rules        []Rule
		all          bool
		except, some int
	}{
		{name: "no deny", denyFirst: true, rules: []Rule{allow}},
		{name: "firewalld deny beats allow", denyFirst: true, rules: []Rule{allow, deny}, all: true},
		{name: "ufw allow first wins", rules: []Rule{allow, deny}},
		{name: "ufw deny first wins", rules: []Rule{deny, allow}, all: true},
		{name: "ufw earlier source allow is an exception", rules: []Rule{allowOne, deny}, all: true, except: 1},
		{name: "one source only", denyFirst: true, rules: []Rule{allow, denyOne}, some: 1},
		{name: "ipv4-only deny leaves ipv6", denyFirst: true, rules: []Rule{{Action: Deny, Port: "6379", Family: "ipv4"}}, some: 1},
		{name: "destination limited", denyFirst: true, rules: []Rule{{Action: Deny, Port: "6379", Destination: "10.1.1.1"}}, some: 1},
		{name: "deny everything", denyFirst: true, rules: []Rule{{Action: Deny}}, all: true},
		{name: "other protocol, port, direction, unresolved service", denyFirst: true, rules: []Rule{
			{Action: Deny, Port: "6379", Protocol: UDP}, {Action: Deny, Port: "80"},
			{Action: Deny, Port: "6379", Direction: Out}, {Action: Deny, ServiceName: "mystery"},
		}},
	}
	for _, tt := range tests {
		got := BlockedOn(Inspection{Active: true, DenyFirst: tt.denyFirst, Rules: tt.rules}, "6379", "", "")
		if (got.All != nil) != tt.all || len(got.Except) != tt.except || len(got.Some) != tt.some {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}

	// A service name is matched by name and by the ports it opens, and a
	// port number by a service rule that resolved to it.
	ssh := Inspection{Active: true, DenyFirst: true, Rules: []Rule{
		{Action: Allow, ServiceName: "ssh", Port: "22", Protocol: TCP},
		{Action: Deny, Port: "22", Protocol: TCP},
	}}
	if BlockedOn(ssh, "", "", "ssh").All == nil {
		t.Error("deny 22 not applied to service ssh")
	}
	denySSH := Inspection{Active: true, Rules: []Rule{{Action: Deny, ServiceName: "ssh", Port: "22", Protocol: TCP}}}
	if BlockedOn(denySSH, "22", "", "").All == nil {
		t.Error("deny ssh not applied to port 22")
	}
	denySSH.Active = false
	if BlockedOn(denySSH, "22", "", "").All != nil {
		t.Error("an inactive firewall blocks nothing")
	}
}
