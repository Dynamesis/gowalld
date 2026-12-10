package firewall

import (
	"fmt"
	"net"
	"slices"
	"strings"
)

// ParseSources splits a comma-separated list of source addresses/CIDRs,
// validating each one. "" or "any" yields a single "" (no restriction).
func ParseSources(s string) ([]string, error) {
	if s = strings.TrimSpace(s); s == "" || strings.EqualFold(s, "any") {
		return []string{""}, nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" || slices.Contains(out, part) {
			continue
		}
		if _, _, err := net.ParseCIDR(part); err != nil && net.ParseIP(part) == nil {
			return nil, fmt.Errorf("invalid source %q (want an IP address or CIDR)", part)
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no source address in %q", s)
	}
	return out, nil
}
