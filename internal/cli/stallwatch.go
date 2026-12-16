package cli

import (
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/stallwatch"
)

// stallWatchCmd is the service's outside stall watch (package stallwatch):
// started by the service with its pid, it reads the heartbeat on its input
// and ends when that closes.
func stallWatchCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "stall-watch PID",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pid, err := strconv.ParseUint(args[0], 10, 32)
			if err != nil {
				return err
			}
			return stallwatch.Run(os.Stdin, os.Stdout, uint32(pid), stallwatch.File(), stallwatch.Old())
		},
	}
}
