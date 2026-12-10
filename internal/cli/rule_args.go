package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Dynamesis/gowalld/internal/firewall"
	"github.com/Dynamesis/gowalld/internal/service"
)

var (
	ruleFrom    string
	ruleTo      string
	ruleIface   string
	ruleComment string
	ruleOut     bool
)

func addRuleFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&ruleFrom, "from", "", "restrict to source IPs/CIDRs, comma-separated (default: any)")
	cmd.Flags().StringVar(&ruleTo, "to", "", "restrict to a destination CIDR (default: any)")
	cmd.Flags().StringVar(&ruleIface, "iface", "", "restrict to a network interface")
	cmd.Flags().StringVar(&ruleComment, "comment", "", "attach a comment to the rule (ufw only)")
	cmd.Flags().BoolVar(&ruleOut, "out", false, "apply to outbound traffic instead of inbound")
}

func runAddRule(cmd *cobra.Command, action firewall.Action, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("expected exactly one argument: <port[/proto]>|<service>")
	}
	port, proto, serviceName, err := firewall.ParseTarget(args[0])
	if err != nil {
		return err
	}
	direction := firewall.In
	if ruleOut {
		direction = firewall.Out
	}
	rule := firewall.Rule{
		Action:      action,
		Direction:   direction,
		Protocol:    proto,
		Port:        port,
		ServiceName: serviceName,
		Source:      ruleFrom,
		Destination: ruleTo,
		Interface:   ruleIface,
		Zone:        flagZone,
		Comment:     ruleComment,
	}

	svc, err := newService(cmd.Context())
	if err != nil {
		return err
	}
	warnComment(svc)
	if err := svc.AddRule(cmd.Context(), rule); err != nil {
		return err
	}
	return offerReload(cmd.Context(), svc)
}

func warnComment(svc *service.Service) {
	if ruleComment != "" && svc.Backend() == firewall.Firewalld {
		fmt.Fprintln(os.Stderr, "warning: firewalld does not support rule comments; the rule is applied without it")
	}
}
