package firewall

import (
	"slices"
	"strconv"
	"strings"
)

// PortBlock is how deny and reject rules affect a port, whoever is asking.
type PortBlock struct {
	All    *Rule  // blocks every source
	Except []Rule // allow rules that still win over All (ufw is first-match)
	Some   []Rule // deny rules that block only part of the traffic
}

// BlockedOn finds the incoming deny rules for a port (or service name).
func BlockedOn(in Inspection, port string, proto Protocol, service string) PortBlock {
	var out PortBlock
	if !in.Active {
		return out
	}
	if proto == "" {
		proto = TCP
	}
	// A service name also stands for whatever ports it resolved to.
	var servicePorts []Rule
	for _, r := range in.Rules {
		if service != "" && r.ServiceName == service && r.Port != "" {
			servicePorts = append(servicePorts, r)
		}
	}
	covers := func(r Rule, port string, proto Protocol) bool {
		if r.Protocol != "" && r.Protocol != proto {
			return false
		}
		if r.Port == "" {
			return r.ServiceName == "" // no port at all means every port
		}
		n, err := strconv.Atoi(port)
		return r.Port == port || (err == nil && PortContains(r.Port, n))
	}
	matches := func(r Rule) bool {
		if service == "" {
			return covers(r, port, proto)
		}
		return r.ServiceName == service || (r.Port == "" && r.ServiceName == "") ||
			slices.ContainsFunc(servicePorts, func(s Rule) bool { return covers(r, s.Port, s.Protocol) })
	}

	var earlier []Rule // source-limited allow rules seen so far
	for _, r := range in.Rules {
		if r.Direction == Out || !matches(r) {
			continue
		}
		anySource := r.Source == "" || strings.EqualFold(r.Source, "any")
		everything := anySource && r.Family == "" && r.Destination == ""
		switch {
		case r.Action == Allow:
			if in.DenyFirst {
				continue
			}
			if everything {
				return out // first match: later deny rules never apply to anyone else
			}
			earlier = append(earlier, r)
		case everything:
			out.All, out.Except = &r, earlier
			return out
		default:
			out.Some = append(out.Some, r)
		}
	}
	return out
}
