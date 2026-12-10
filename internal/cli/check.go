package cli

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

var (
	checkFrom   string
	checkExpect string
)

var checkCmd = &cobra.Command{
	Use:   "check <port[/proto]> --from <ip>[,<ip>...]",
	Short: "Test whether the rules let an address connect to a port",
	Long: `check reads the active rules and says whether an incoming connection from each
address would be allowed, and which rule decides. It sends no packets, so it
can't see Docker, direct rules, policies, other firewalls or whether anything
is listening.

With --expect it exits non-zero unless every address gets that result.`,
	Example: "  gowalld check 6379 --from 10.0.0.5 --expect allow\n  gowalld check 6379 --from 203.0.113.9 --expect block",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		port, proto, _, err := firewall.ParseTarget(args[0])
		if err != nil {
			return err
		}
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return fmt.Errorf("check needs a single port number, got %q", args[0])
		}
		if proto == "" {
			proto = firewall.TCP
		}
		if checkExpect != "" && checkExpect != "allow" && checkExpect != "block" {
			return fmt.Errorf("invalid --expect %q (want allow or block)", checkExpect)
		}
		addresses := strings.Split(checkFrom, ",")
		for i := range addresses {
			addresses[i] = strings.TrimSpace(addresses[i])
			if net.ParseIP(addresses[i]) == nil {
				return fmt.Errorf("--from needs IP addresses, got %q", addresses[i])
			}
		}

		svc, err := newService(cmd.Context())
		if err != nil {
			return err
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "FROM\tPORT\tRESULT\tBECAUSE")
		failed := 0
		var unchecked []string
		for _, from := range addresses {
			in, err := svc.Inspect(cmd.Context(), flagZone, from)
			if err != nil {
				return err
			}
			v := firewall.Evaluate(in, firewall.Query{Port: number, Protocol: proto, From: from, Local: isLocal(from)})
			result := "allowed"
			if v.Action != firewall.Allow {
				result = "blocked"
			}
			if checkExpect != "" && (len(v.Unchecked) > 0 || (checkExpect == "allow") != (v.Action == firewall.Allow)) {
				failed++
			}
			for _, u := range v.Unchecked {
				if !slices.Contains(unchecked, u) {
					unchecked = append(unchecked, u)
				}
			}
			fmt.Fprintf(w, "%s\t%d/%s\t%s\t%s\n", from, number, proto, result, v.Reason)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		if len(unchecked) > 0 {
			fmt.Println("\nNot evaluated, so the result may be wrong:")
			for _, u := range unchecked {
				fmt.Println("  " + u)
			}
		}
		if failed > 0 {
			return fmt.Errorf("%d of %d address(es) not confirmed as %q", failed, len(addresses), checkExpect)
		}
		return nil
	},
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

func init() {
	checkCmd.Flags().StringVar(&checkFrom, "from", "", "source IP address(es) to test, comma-separated")
	checkCmd.Flags().StringVar(&checkExpect, "expect", "", "fail unless every address is: allow or block")
	_ = checkCmd.MarkFlagRequired("from")
}
