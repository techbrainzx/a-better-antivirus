package cli

import (
	"errors"
	"fmt"
	"log"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// stopCmds groups service controls and the background stop check.
func stopCmds() []*cobra.Command {
	stop := &cobra.Command{
		Use:   "stop",
		Short: "Switch protection off until you start it again or restart",
		Long: "Stops ABA's background service: nothing is watched until `aba start`, or until this " + platform.PC + "\n" +
			"restarts.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if st, _ := svcctl.Status(); st == svcctl.NotInstalled {
				return exitf("ABA isn't installed")
			} else if st == svcctl.Stopped {
				fmt.Println(ui.Dim.Render("ABA is off already.") + "  " + ui.Hint("Start it:", "aba start"))
				return nil
			}
			_, err := offwatch.PersonStops(false)
			if err != nil {
				return err
			}
			if err := svcctl.StopFor(config.StopByPerson); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " ABA is off. Nothing is watched until you run " + ui.Code.Render("aba start") + " or restart this " + platform.PC + ".")
			return nil
		},
	}
	start := &cobra.Command{
		Use:   "start",
		Short: "Switch protection back on",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if st, _ := svcctl.Status(); st == svcctl.NotInstalled {
				return exitf("ABA isn't installed")
			}
			if err := svcctl.Start(); errors.Is(err, svcctl.ErrStillStarting) {
				fmt.Println("The ABA service is still starting; it finishes by itself in a moment. " + ui.Hint("Check:", "aba status"))
				return nil
			} else if err != nil {
				return err
			}
			fmt.Println("The ABA service is running. " + ui.Hint("Check protection:", "aba doctor"))
			return nil
		},
	}
	check := &cobra.Command{
		Use:    "stop-check",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdminQuietly("the stop check"); err != nil {
				return err
			}
			return offwatch.RunCheck(log.New(cmd.ErrOrStderr(), "", log.LstdFlags).Printf)
		},
	}
	return []*cobra.Command{stop, start, check}
}
