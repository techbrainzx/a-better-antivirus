package cli

import (
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// pageMarkCmd is `aba page-mark <name> <value>`: the app saves what its
// pages remember the person saw or reviewed (config.PageMarks) in ABA's
// admin-only data folder, not in the page's own storage. For the app
// (its page-mark action); not listed in help.
func pageMarkCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "page-mark <name> <value>",
		Short:  "Save what the app showed you (the app's own)",
		Hidden: true,
		Args:   cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if err := config.SetPageMark(args[0], args[1]); err != nil {
				return exitf("%v", err)
			}
			setDetails(map[string]string{"name": args[0]})
			return nil
		},
	}
}
