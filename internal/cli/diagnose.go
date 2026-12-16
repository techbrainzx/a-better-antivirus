package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/stallwatch"
)

// diagnoseCmd: switches for finding out what went wrong, for testers
// (docs/test-runs/2026-12-10-stall.md). Hidden: nothing a person needs.
func diagnoseCmd() *cobra.Command {
	c := &cobra.Command{Use: "diagnose", Hidden: true, Short: "Switches for finding out what went wrong (testers)"}
	c.AddCommand(&cobra.Command{
		Use:   "stalls [on|off|status]",
		Short: "The outside stall watch: a small process that writes down what it sees while the service is stalled",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			what := "status"
			if len(args) == 1 {
				what = strings.ToLower(args[0])
			}
			if what == "status" {
				cfg, err := mustConfig()
				if err != nil {
					return err
				}
				state := "off"
				if cfg.StallWatch {
					state = "on (it writes " + stallwatch.File() + " when the service stalls)"
				}
				fmt.Println("The stall watch is " + state + ".")
				if st, err := config.LoadState(); err == nil {
					fmt.Println("Stalls: " + st.StallSummary(time.Now()) + ".")
				}
				return nil
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			switch what {
			case "on":
				cfg.StallWatch = true
			case "off":
				cfg.StallWatch = false
			default:
				return exitf("use `aba diagnose stalls on`, `off` or `status`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println("The stall watch is " + what + " (the service starts or ends it within a few seconds).")
			return install.Reload()
		},
	})
	return c
}
