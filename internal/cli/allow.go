package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// allowCmd shows and takes back the "Always allow this program for these
// stores" answers (State.BudgetAlways; given by `aba resume --always` or
// the app's held card). (The app's own page for them is still to come.)
func allowCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "allow",
		Short: "The programs you always allowed to read your logins",
		Long: "When ABA holds a program that read more of your logins than it needs, \"Always allow\" lets\n" +
			"it read those from now on. `aba allow list` shows each one; `aba allow remove <number>` takes\n" +
			"it back (the next time it reads them, ABA holds it again).",
		Example: "  aba allow list\n  aba allow remove 2",
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, args []string) error { return allowList() },
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "The programs you always allowed, numbered",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return allowList() },
	}
	remove := &cobra.Command{
		Use:   "remove <number>",
		Short: "Take one back (its number is in `aba allow list`)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			return allowRemove(args[0])
		},
	}
	c.AddCommand(list, remove)
	return c
}

// allowWords is an always-allowed program in words: its file, and for an
// interpreter the script it runs.
func allowWords(b config.BudgetAlways) string {
	if img, script, ok := strings.Cut(b.Program(), "\x00"); ok {
		script, _, _ = strings.Cut(script, "\x00") // (its size and change time: not words)
		return img + " running " + script
	}
	return b.Program()
}

func allowList() error {
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	if len(st.BudgetAlways) == 0 {
		fmt.Println(ui.Dim.Render("No program is always allowed."))
		return nil
	}
	for i, b := range st.BudgetAlways {
		fmt.Printf("%d. %s\n   %s\n", i+1, allowWords(b), ui.Dim.Render(allowWhat(b)))
	}
	fmt.Println(ui.Hint("Take one back:", "aba allow remove <number>"))
	return nil
}

// allowWhat is what an always-allowed program may read, and since when.
func allowWhat(b config.BudgetAlways) string {
	what := strings.Join(b.Read, ", ")
	if what == "" {
		what = strconv.Itoa(len(b.Units)) + " stores"
	}
	return "may read " + what + " · since " + b.At.Local().Format("2006-01-02")
}

func allowRemove(arg string) error {
	n, err := strconv.Atoi(strings.TrimSpace(arg))
	if err != nil || n < 1 {
		return fmt.Errorf("%q isn't a number from `aba allow list`", arg)
	}
	var gone config.BudgetAlways
	err = config.UpdateState(func(st *config.State) error {
		var ok bool
		if gone, ok = st.TakeBackAlways(n); !ok {
			return fmt.Errorf("there's no number %d in `aba allow list`", n)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := allowReload(); err != nil {
		fmt.Println(ui.Warn.Render(ui.IconWarn) + " ABA's service didn't pick it up yet: " + err.Error())
	}
	logAnswer("Take back Always allow", gone.AlertID, allowWords(gone), "taken back")
	fmt.Println(ui.Good.Render(ui.IconOK) + " Taken back: " + allowWords(gone) + ui.Dim.Render(" is held again when it reads them."))
	return nil
}

// allowReload tells the service (a var for tests).
var allowReload = install.Reload
