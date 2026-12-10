package firewalld

import (
	"context"
	"regexp"
	"strings"

	gexec "github.com/Dynamesis/gowalld/internal/exec"
	"github.com/Dynamesis/gowalld/internal/firewall"
)

var _ firewall.Inspector = (*Backend)(nil)

var (
	familyRE = regexp.MustCompile(`\bfamily="(ipv[46])"`)
	// Every rich-rule element the parser understands. Anything left over
	// (NOT, log, limit, ipset, priority, ...) means the rule can't be trusted.
	understoodRE = regexp.MustCompile(`^rule\b|\bfamily="ipv[46]"|\b(source|destination) address="[^"]*"|\bservice name="[^"]*"|\bport port="[^"]*" protocol="(tcp|udp)"|\b(accept|drop|reject)\b|\btype="[^"]*"`)
)

// Inspect reads the runtime configuration (what is enforced right now) of the
// zone that traffic from `from` lands in, unless zone is given.
func (b *Backend) Inspect(ctx context.Context, zone, from string) (firewall.Inspection, error) {
	in := firewall.Inspection{DenyFirst: true}
	state, _ := b.runner.Run(ctx, gexec.Read, binary, "--state")
	if in.Active = isRunning(state.Stdout); !in.Active {
		return in, nil
	}

	if zone == "" {
		var err error
		if zone, err = b.zoneFor(ctx, from); err != nil {
			return in, err
		}
	}
	in.Zone = zone

	res, err := b.runner.Run(ctx, gexec.Read, binary, "--zone="+zone, "--list-all")
	if err != nil {
		return in, err
	}
	in.Default = mapTarget(parseListAll(res.Stdout, zone, false).Target)

	for _, raw := range strings.Split(res.Stdout, "\n") {
		line := strings.TrimSpace(raw)
		key, value, _ := strings.Cut(line, ":")
		switch {
		case strings.HasPrefix(line, "rule "):
			rule, ok := parseRichRule(line)
			if !ok || strings.TrimSpace(understoodRE.ReplaceAllString(line, "")) != "" {
				in.Unchecked = append(in.Unchecked, "rich rule: "+line)
				continue
			}
			c := firewall.CheckRule{Rule: rule}
			if m := familyRE.FindStringSubmatch(line); m != nil {
				c.Family = m[1]
			}
			b.addResolved(ctx, &in, c)
		case key == "services" || key == "ports":
			for _, r := range parseListAll(line, zone, false).Rules {
				b.addResolved(ctx, &in, firewall.CheckRule{Rule: r})
			}
		case (key == "forward-ports" || key == "source-ports" || key == "protocols") && strings.TrimSpace(value) != "":
			in.Unchecked = append(in.Unchecked, line)
		}
	}
	return in, nil
}

// zoneFor picks the zone bound to a source range containing from, else the
// default zone. Interface bindings can't be resolved from an address alone.
func (b *Backend) zoneFor(ctx context.Context, from string) (string, error) {
	zone, err := b.zoneOrDefault(ctx, "")
	if err != nil {
		return "", err
	}
	res, err := b.runner.Run(ctx, gexec.Read, binary, "--get-active-zones")
	if err != nil {
		return "", err
	}
	current := ""
	for _, line := range strings.Split(res.Stdout, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case line[0] != ' ' && line[0] != '\t':
			current = f[0]
		case f[0] == "sources:":
			for _, src := range f[1:] {
				if firewall.SourceContains(src, from) {
					return current, nil
				}
			}
		}
	}
	return zone, nil
}

// addResolved appends r, replacing a service name with the ports it opens.
func (b *Backend) addResolved(ctx context.Context, in *firewall.Inspection, r firewall.CheckRule) {
	if r.ServiceName == "" {
		in.Rules = append(in.Rules, r)
		return
	}
	res, err := b.runner.Run(ctx, gexec.Read, binary, "--info-service="+r.ServiceName)
	if err != nil {
		in.Unchecked = append(in.Unchecked, "service "+r.ServiceName+": could not read its ports")
		return
	}
	for _, raw := range strings.Split(res.Stdout, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(raw), ":")
		value = strings.TrimSpace(value)
		switch {
		case value == "":
		case key == "ports":
			for _, spec := range strings.Fields(value) {
				c := r
				c.Port, c.Protocol = splitPortProto(spec)
				in.Rules = append(in.Rules, c)
			}
		case key == "destination":
			// e.g. dhcpv6-client only accepts link-local IPv6 traffic.
			for i := range in.Rules {
				if in.Rules[i].ServiceName == r.ServiceName {
					in.Rules[i].Destination = value
				}
			}
		case key == "includes":
			in.Unchecked = append(in.Unchecked, "service "+r.ServiceName+" includes "+value)
		}
	}
}
