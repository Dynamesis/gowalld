package firewall

import (
	"context"
	"fmt"
	"strings"
)

// CheckRule is a Rule as the checker sees it: service names resolved to ports,
// plus the address family it is limited to ("" means both).
type CheckRule struct {
	Rule
	Family string
}

// Inspection is the live configuration that applies to one source address.
type Inspection struct {
	Active    bool
	Zone      string // firewalld only
	Default   Action
	DenyFirst bool // firewalld: any matching drop/reject beats an accept
	Rules     []CheckRule
	Unchecked []string // configuration that could change the answer but isn't evaluated
}

// Inspector is implemented by backends that support `gowalld check`.
type Inspector interface {
	Inspect(ctx context.Context, zone, from string) (Inspection, error)
}

// Query is one incoming connection to evaluate.
type Query struct {
	Port     int
	Protocol Protocol
	From     string
	Local    bool // From is this host itself
}

// Verdict is the answer for a Query.
type Verdict struct {
	Action    Action
	Reason    string
	Unchecked []string
}

// Evaluate answers q from in. It reads the configuration; it sends no packets.
func Evaluate(in Inspection, q Query) Verdict {
	switch {
	case !in.Active:
		return Verdict{Action: Allow, Reason: "the firewall is not running"}
	case q.Local:
		return Verdict{Action: Allow, Reason: "traffic from this host is always accepted"}
	}

	v := Verdict{Unchecked: append([]string(nil), in.Unchecked...)}
	ipv6 := strings.Contains(q.From, ":")
	var match *CheckRule
	for i := range in.Rules {
		r := &in.Rules[i]
		if r.Direction == Out || (r.Protocol != "" && r.Protocol != q.Protocol) ||
			(r.Family == "ipv4" && ipv6) || (r.Family == "ipv6" && !ipv6) {
			continue
		}
		if r.Port == "" && r.ServiceName != "" { // unresolved service
			continue
		}
		if r.Port != "" && !PortContains(r.Port, q.Port) || !SourceContains(r.Source, q.From) {
			continue
		}
		if r.Destination != "" {
			v.Unchecked = append(v.Unchecked, fmt.Sprintf("%s %s is limited to destination %s", r.Action, ruleTarget(r.Rule), r.Destination))
			continue
		}
		if match == nil || (in.DenyFirst && match.Action == Allow && r.Action != Allow) {
			match = r
		}
	}

	if match == nil {
		v.Action, v.Reason = in.Default, "no rule matches; default policy"
	} else {
		source := match.Source
		if source == "" {
			source = "any"
		}
		v.Action = match.Action
		v.Reason = fmt.Sprintf("rule: %s %s from %s", match.Action, ruleTarget(match.Rule), source)
	}
	if in.Zone != "" {
		v.Reason += " (zone " + in.Zone + ")"
	}
	return v
}

func ruleTarget(r Rule) string {
	switch {
	case r.ServiceName != "":
		return "service " + r.ServiceName
	case r.Port == "":
		return "all ports"
	case r.Protocol == "":
		return r.Port
	}
	return r.Port + "/" + string(r.Protocol)
}
