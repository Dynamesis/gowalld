package service

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

// CheckResult is the answer for one source address.
type CheckResult struct {
	From     string
	Port     int
	Protocol firewall.Protocol
	firewall.Verdict
}

// Check says whether the active rules let each address in from (comma-separated
// IPs) connect to target ("6379" or "53/udp"). It sends no packets.
func (s *Service) Check(ctx context.Context, zone, target, from string) ([]CheckResult, error) {
	port, proto, _, err := firewall.ParseTarget(target)
	if err != nil {
		return nil, err
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return nil, fmt.Errorf("check needs a single port number, got %q", target)
	}
	if proto == "" {
		proto = firewall.TCP
	}
	addresses := strings.Split(from, ",")
	for i := range addresses {
		addresses[i] = strings.TrimSpace(addresses[i])
		if net.ParseIP(addresses[i]) == nil {
			return nil, fmt.Errorf("check needs IP addresses to test from, got %q", addresses[i])
		}
	}

	var results []CheckResult
	for _, address := range addresses {
		in, err := s.Inspect(ctx, zone, address)
		if err != nil {
			return nil, err
		}
		results = append(results, CheckResult{
			From: address, Port: number, Protocol: proto,
			Verdict: firewall.Evaluate(in, firewall.Query{Port: number, Protocol: proto, From: address, Local: isLocal(address)}),
		})
	}
	return results, nil
}

// isLocal reports whether ip is this host: loopback or one of its own
// addresses, which both firewalls accept on the loopback interface.
func isLocal(ip string) bool {
	addr := net.ParseIP(ip)
	if addr.IsLoopback() {
		return true
	}
	own, _ := net.InterfaceAddrs()
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(addr) {
			return true
		}
	}
	return false
}
