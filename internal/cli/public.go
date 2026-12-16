package cli

import (
	"errors"
	"os"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The standalone client passes the user's arguments unchanged after this
// marker. The installed commands retain every feature and permission check.
const publicCLI = "public-cli-v1"

func publicInvocation() bool {
	return len(os.Args) > 1 && os.Args[1] == publicCLI
}

// executePublic validates the selected command before invoking Cobra once.
// Simply removing hidden commands would let "update apply" fall through to
// the runnable "update" parent. Check the actual path, including aliases.
func executePublic(root *cobra.Command, args []string) error {
	root.InitDefaultHelpCmd()
	initPublicFlags(root)
	cmd, rest, err := findPublic(root, args)
	if err != nil {
		return err
	}

	// ParseAll uses the command's own flag syntax (including -xyz, values
	// and --) without setting any values or invoking any command.
	flags := cmd.Flags()
	if err := flags.ParseAll(rest, func(f *pflag.Flag, value string) error {
		if f.Hidden && f != root.PersistentFlags().Lookup("json") && f != root.PersistentFlags().Lookup("yes") {
			return errors.New("that option is private to ABA")
		}
		// A later --yes=false must never restore permission prompts to a
		// machine-readable request. Some commands also spell this flag -y.
		if f.Name == "yes" && jsonMode {
			if yes, err := strconv.ParseBool(value); err == nil && !yes {
				return errors.New("--json requires non-interactive answers, remove --yes=false")
			}
		}
		return nil
	}); err != nil {
		return err
	}

	if cmd.Name() == "help" {
		// Cobra's help command performs a second lookup using its positionals.
		if _, _, err := findPublic(root, flags.Args()); err != nil {
			return err
		}
	}
	// Cobra stops command lookup at --. Don't let a misplaced command
	// silently run the dashboard or a parent like update.
	if cmd.Args == nil && cmd.Use == cmd.Name() && flags.NArg() != 0 {
		return cobra.NoArgs(cmd, flags.Args())
	}

	root.SetArgs(args)
	return root.Execute()
}

// Register Cobra's implicit boolean flags before Find so a leading -h or
// --version cannot be mistaken for a flag consuming the next command name.
func initPublicFlags(c *cobra.Command) {
	c.InitDefaultHelpFlag()
	c.InitDefaultVersionFlag()
	for _, sub := range c.Commands() {
		initPublicFlags(sub)
	}
}

func findPublic(root *cobra.Command, args []string) (*cobra.Command, []string, error) {
	cmd, rest, err := root.Find(args)
	if err != nil {
		return nil, nil, err
	}
	for c := cmd; c != nil; c = c.Parent() {
		if c.Hidden {
			return nil, nil, errors.New("that command is private to ABA")
		}
	}
	return cmd, rest, nil
}
