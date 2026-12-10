package cli

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

var (
	editAction string
	editPort   string
)

var editCmd = &cobra.Command{
	Use:   "edit <id|index>",
	Short: "Change a rule's action/port/source/etc.; anything not passed is kept",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ref := firewall.RuleRef{ID: args[0], Zone: flagZone}
		if n, err := strconv.Atoi(args[0]); err == nil {
			ref = firewall.RuleRef{Index: n, Zone: flagZone}
		}
		svc, err := newService(cmd.Context())
		if err != nil {
			return err
		}
		old, err := svc.Find(cmd.Context(), ref)
		if err != nil {
			return err
		}
		updated, err := applyEdit(cmd, old)
		if err != nil {
			return err
		}
		warnComment(svc)
		if err := svc.EditRule(cmd.Context(), firewall.RuleRef{ID: old.ID, Zone: flagZone}, updated); err != nil {
			return err
		}
		return offerReload(cmd.Context(), svc)
	},
}

// applyEdit returns old with only the flags the user actually passed applied.
func applyEdit(cmd *cobra.Command, old firewall.Rule) (firewall.Rule, error) {
	r, changed := old, cmd.Flags().Changed
	r.ID = ""
	if changed("action") {
		switch a := firewall.Action(editAction); a {
		case firewall.Allow, firewall.Deny, firewall.Reject:
			r.Action = a
		default:
			return r, fmt.Errorf("invalid --action %q (want allow, deny, or reject)", editAction)
		}
	}
	if changed("port") {
		port, proto, service, err := firewall.ParseTarget(editPort)
		if err != nil {
			return r, err
		}
		r.Port, r.Protocol, r.ServiceName = port, proto, service
	}
	if changed("from") {
		r.Source = ruleFrom
	}
	if changed("to") {
		r.Destination = ruleTo
	}
	if changed("iface") {
		r.Interface = ruleIface
	}
	if changed("comment") {
		r.Comment = ruleComment
	}
	if changed("out") {
		r.Direction = firewall.In
		if ruleOut {
			r.Direction = firewall.Out
		}
	}
	return r, nil
}

func init() {
	addRuleFlags(editCmd)
	editCmd.Flags().StringVar(&editPort, "port", "", "new port[/proto] or service name")
	editCmd.Flags().StringVar(&editAction, "action", "", "new action: allow, deny, or reject")
}
