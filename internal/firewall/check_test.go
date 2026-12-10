package firewall

import "testing"

func TestEvaluate(t *testing.T) {
	allow := Rule{Action: Allow, Port: "6379", Protocol: TCP, Source: "10.0.0.0/24"}
	deny := Rule{Action: Deny, Port: "6379", Protocol: TCP}
	ipv4Deny := deny
	ipv4Deny.Family = "ipv4"
	cases := []struct {
		name      string
		rules     []Rule
		denyFirst bool
		from      string
		local     bool
		want      Action
		unsure    bool
	}{
		{name: "source in range", rules: []Rule{allow}, from: "10.0.0.5", want: Allow},
		{name: "source outside -> default", rules: []Rule{allow}, from: "10.0.1.5", want: Deny},
		{name: "firewalld: deny beats allow", rules: []Rule{allow, deny}, denyFirst: true, from: "10.0.0.5", want: Deny},
		{name: "ufw: first match wins", rules: []Rule{allow, deny}, from: "10.0.0.5", want: Allow},
		{name: "ipv4-only deny leaves ipv6 open", rules: []Rule{{Action: Allow, Port: "6379"}, ipv4Deny}, denyFirst: true, from: "2001:db8::1", want: Allow},
		{name: "other port", rules: []Rule{{Action: Allow, Port: "80"}}, from: "10.0.0.5", want: Deny},
		{name: "range", rules: []Rule{{Action: Allow, Port: "6000-7000"}}, from: "10.0.0.5", want: Allow},
		{name: "udp rule does not open tcp", rules: []Rule{{Action: Allow, Port: "6379", Protocol: UDP}}, from: "10.0.0.5", want: Deny},
		{name: "unresolved service", rules: []Rule{{Action: Allow, ServiceName: "x"}}, from: "10.0.0.5", want: Deny},
		{name: "from this host", rules: []Rule{deny}, denyFirst: true, from: "10.0.0.5", local: true, want: Allow},
		{name: "destination-limited rule is not guessed", rules: []Rule{{Action: Allow, Port: "6379", Destination: "10.9.9.9"}}, from: "10.0.0.5", want: Deny, unsure: true},
	}
	for _, tc := range cases {
		in := Inspection{Active: true, Default: Deny, DenyFirst: tc.denyFirst, Rules: tc.rules}
		v := Evaluate(in, Query{Port: 6379, Protocol: TCP, From: tc.from, Local: tc.local})
		if v.Action != tc.want || (len(v.Unchecked) > 0) != tc.unsure {
			t.Errorf("%s: got %s %v, want %s unsure=%v", tc.name, v.Action, v.Unchecked, tc.want, tc.unsure)
		}
	}
	if v := Evaluate(Inspection{Active: false}, Query{Port: 1, From: "10.0.0.5"}); v.Action != Allow {
		t.Errorf("inactive firewall: got %s, want allow", v.Action)
	}
}
