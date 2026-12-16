package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
)

func reconnectCmd() *cobra.Command {
	var reviewed string
	cmd := &cobra.Command{
		Use:   "reconnect <alert-id>",
		Short: "Review how to remove computer isolation and keep program restrictions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			id := args[0]
			if !cmd.Flags().Changed("reviewed") {
				st, err := config.LoadState()
				if err != nil {
					return err
				}
				p := respond.PreviewReconnect(st)
				if p == nil || st.Isolation.AlertID != id {
					return exitf("no matching isolation record to review")
				}
				setDetails(p)
				fmt.Printf("Re-enable %d adapters and remove computer isolation.\n", p.Adapters)
				fmt.Printf("Unchanged for this alert: %d frozen processes, %d program blocks.\n", p.Owner.Frozen, p.Owner.Blocked)
				fmt.Printf("Unchanged for other alerts: %d frozen processes, %d program blocks.\n", p.Others.Frozen, p.Others.Blocked)
				fmt.Printf("To confirm: aba reconnect --reviewed=%s -- %s\n", p.Digest, id)
				return nil
			}
			r, err := respond.Reconnect(id, reviewed)
			setDetails(r)
			if !r.Changed {
				fmt.Printf("Adapters enabled: %d, failed: %d. Isolation rules: %s. Record saved: %t.\n", r.Enabled, r.Failed, r.Firewall, r.Saved)
			}
			return err
		},
	}
	cmd.Flags().StringVar(&reviewed, "reviewed", "", "apply only the reviewed isolation record")
	return cmd
}
