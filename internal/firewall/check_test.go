package firewall

import "testing"

func TestEvaluate(t *testing.T) {
	allow := Rule{Action: Allow, Port: "6379", Protocol: TCP, Source: "10.0.0.0/24"}
	deny := Rule{Action: Deny, Port: "6379", Protocol: TCP}
	cases := []struct {
		name      string
		rules     []CheckRule
		denyFirst bool
		from      string
		local     bool
		want      Action
		unsure    bool
	}{
		{name: "source in range", rules: []CheckRule{{Rule: allow}}, from: "10.0.0.5", want: Allow},
		{name: "source outside -> default", rules: []CheckRule{{Rule: allow}}, from: "10.0.1.5", want: Deny},
		{name: "firewalld: deny beats allow", rules: []CheckRule{{Rule: allow}, {Rule: deny}}, denyFirst: true, from: "10.0.0.5", want: Deny},
		{name: "ufw: first match wins", rules: []CheckRule{{Rule: allow}, {Rule: deny}}, from: "10.0.0.5", want: Allow},
		{name: "ipv4-only deny leaves ipv6 open", rules: []CheckRule{{Rule: Rule{Action: Allow, Port: "6379"}}, {Rule: deny, Family: "ipv4"}}, denyFirst: true, from: "2001:db8::1", want: Allow},
		{name: "other port", rules: []CheckRule{{Rule: Rule{Action: Allow, Port: "80"}}}, from: "10.0.0.5", want: Deny},
		{name: "range", rules: []CheckRule{{Rule: Rule{Action: Allow, Port: "6000-7000"}}}, from: "10.0.0.5", want: Allow},
		{name: "udp rule does not open tcp", rules: []CheckRule{{Rule: Rule{Action: Allow, Port: "6379", Protocol: UDP}}}, from: "10.0.0.5", want: Deny},
		{name: "unresolved service", rules: []CheckRule{{Rule: Rule{Action: Allow, ServiceName: "x"}}}, from: "10.0.0.5", want: Deny},
		{name: "from this host", rules: []CheckRule{{Rule: deny}}, denyFirst: true, from: "10.0.0.5", local: true, want: Allow},
		{name: "destination-limited rule is not guessed", rules: []CheckRule{{Rule: Rule{Action: Allow, Port: "6379", Destination: "10.9.9.9"}}}, from: "10.0.0.5", want: Deny, unsure: true},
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
