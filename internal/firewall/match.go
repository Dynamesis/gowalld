package firewall

import (
	"net"
	"strconv"
	"strings"
)

// PortContains reports whether port falls inside spec: "22", "8000-9000" or a
// comma-separated mix of both.
func PortContains(spec string, port int) bool {
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		if !isRange {
			hi = lo
		}
		a, errA := strconv.Atoi(lo)
		b, errB := strconv.Atoi(hi)
		if errA == nil && errB == nil && port >= a && port <= b {
			return true
		}
	}
	return false
}

// SourceContains reports whether a rule's source ("", "any", IP or CIDR)
// includes ip.
func SourceContains(source, ip string) bool {
	source = strings.TrimSpace(source)
	if source == "" || strings.EqualFold(source, "any") {
		return true
	}
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	if _, cidr, err := net.ParseCIDR(source); err == nil {
		return cidr.Contains(addr)
	}
	return net.ParseIP(source).Equal(addr)
}
