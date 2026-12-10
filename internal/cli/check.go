package cli

import (
	"fmt"
	"os"
	"slices"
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
		if checkExpect != "" && checkExpect != "allow" && checkExpect != "block" {
			return fmt.Errorf("invalid --expect %q (want allow or block)", checkExpect)
		}

		svc, err := newService(cmd.Context())
		if err != nil {
			return err
		}
		results, err := svc.Check(cmd.Context(), flagZone, args[0], checkFrom)
		if err != nil {
			return err
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "FROM\tPORT\tRESULT\tBECAUSE")
		failed := 0
		var unchecked []string
		for _, v := range results {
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
			fmt.Fprintf(w, "%s\t%d/%s\t%s\t%s\n", v.From, v.Port, v.Protocol, result, v.Reason)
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
			return fmt.Errorf("%d of %d address(es) not confirmed as %q", failed, len(results), checkExpect)
		}
		return nil
	},
}

func init() {
	checkCmd.Flags().StringVar(&checkFrom, "from", "", "source IP address(es) to test, comma-separated")
	checkCmd.Flags().StringVar(&checkExpect, "expect", "", "fail unless every address is: allow or block")
	_ = checkCmd.MarkFlagRequired("from")
}
