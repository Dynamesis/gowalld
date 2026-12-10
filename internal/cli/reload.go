package cli

import (
	"context"
	"errors"

	"github.com/spf13/cobra"

	"github.com/Dynamesis/gowalld/internal/firewall"
	"github.com/Dynamesis/gowalld/internal/service"
)

// offerReload asks, after a successful change, whether to reload firewalld.
// Changes are already live and permanent, so declining is fine; --yes and
// --dry-run never reload on their own.
func offerReload(ctx context.Context, svc *service.Service) error {
	if flagYes || flagDryRun || svc.Backend() != firewall.Firewalld {
		return nil
	}
	if err := svc.Reload(ctx); !errors.Is(err, service.ErrCancelled) {
		return err
	}
	return nil
}

var reloadCmd = &cobra.Command{
	Use:   "reload",
	Short: "Reload the firewall backend",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, err := newService(cmd.Context())
		if err != nil {
			return err
		}
		return svc.Reload(cmd.Context())
	},
}
