package ufw

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	gexec "github.com/Dynamesis/gowalld/internal/exec"
	"github.com/Dynamesis/gowalld/internal/firewall"
)

var _ firewall.Inspector = (*Backend)(nil)

var (
	limitRE   = regexp.MustCompile(`^\[\s*(\d+)\].*\sLIMIT\s+IN\s`)
	appPortRE = regexp.MustCompile(`^\s+([\d,:]+)(?:/(tcp|udp))?\s*$`)
)

// Inspect returns the rules in ufw's evaluation order. zone and from are
// unused: ufw has no zones.
func (b *Backend) Inspect(ctx context.Context, _, _ string) (firewall.Inspection, error) {
	var in firewall.Inspection
	status, err := b.Status(ctx)
	if err != nil {
		return in, err
	}
	in.Active, in.Default = status.Enabled, status.DefaultIn
	if !in.Active {
		return in, nil
	}

	res, err := b.runner.Run(ctx, gexec.Read, binary, "status", "numbered")
	if err != nil {
		return in, err
	}
	limited := map[string]bool{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if m := limitRE.FindStringSubmatch(line); m != nil {
			limited[m[1]] = true
		}
	}
	numbered, err := listNumbered(res.Stdout)
	if err != nil {
		return in, err
	}
	for _, nr := range numbered {
		r := nr.Rule
		if limited[strconv.Itoa(nr.Index)] {
			r.Action = firewall.Allow // rate limited, but let through
		}
		if r.ServiceName == "" {
			in.Rules = append(in.Rules, firewall.CheckRule{Rule: r})
			continue
		}
		info, err := b.runner.Run(ctx, gexec.Read, binary, "app", "info", r.ServiceName)
		found := false
		for _, line := range strings.Split(info.Stdout, "\n") {
			if m := appPortRE.FindStringSubmatch(strings.TrimRight(line, "\r")); err == nil && m != nil {
				c := r
				c.Port, c.Protocol, found = portFromUfw(m[1]), firewall.Protocol(m[2]), true
				in.Rules = append(in.Rules, firewall.CheckRule{Rule: c})
			}
		}
		if !found {
			in.Unchecked = append(in.Unchecked, "rule for "+r.ServiceName+": could not resolve its ports")
		}
	}
	return in, nil
}
