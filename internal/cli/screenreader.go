package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// screenReaderCmd is `aba screen-reader [on|off]` (Linux): "Screen reader
// support" for ABA's window (S02, round 3). Off by default: the window
// keeps the desktop's accessibility bridge out, because any other program
// of the person's could read the unlocked window (where the baits are,
// above all) and press its buttons through it. On, only the system's own
// bridge may load. Switching it on needs an administrator's password (the
// setting is a file of root's, never a desktop setting another program
// could flip); the CLI works the same either way.
func screenReaderCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "screen-reader [on|off]",
		Short: "Let screen readers reach ABA's window (off by default; needs the administrator password)",
		Long: "ABA's window keeps screen readers out by default: the same channel would let any other program of\n" +
			"yours read the unlocked window (where your baits are) and press its buttons. Switch it on to use\n" +
			"Orca or another screen reader with the window; only the system's own accessibility bridge is\n" +
			"loaded, and the cost is that other programs of yours can read the unlocked window too. Every\n" +
			"command of `aba` works without the window either way. Restart the app after a change.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f := paths.ScreenReaderFile()
			if f == "" {
				fmt.Println("Screen readers reach ABA's window on this system as they reach any app: nothing to switch.")
				return nil
			}
			_, err := os.Lstat(f)
			on := err == nil
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if on {
					state = ui.Good.Render("on")
				}
				setDetails(map[string]any{"on": on})
				fmt.Println("Screen reader support in ABA's window is " + state + ".  " + ui.Hint("Change:", "sudo aba screen-reader on|off"))
				return nil
			}
			want := strings.ToLower(args[0])
			if want != "on" && want != "off" {
				return exitf("use `aba screen-reader on` or `aba screen-reader off`")
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			if want == "on" {
				if err := os.WriteFile(f, []byte("Screen reader support is on: ABA's window lets the system's accessibility bridge load. `sudo aba screen-reader off` switches it off.\n"), 0o644); err != nil {
					return err
				}
				os.Chmod(f, 0o644)
				fmt.Println(ui.Good.Render(ui.IconOK) + " Screen reader support is on. Restart ABA's window to use it.")
				fmt.Println(ui.Dim.Render("Other programs of yours can now read the unlocked window, as your screen reader does."))
			} else {
				if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				fmt.Println(ui.Good.Render(ui.IconOK) + " Screen reader support is off. Restart ABA's window for it to apply.")
			}
			setDetails(map[string]any{"on": want == "on"})
			return nil
		},
	}
}

// screenReaderHint says, under the dashboard (Linux, while screen reader
// support is off), how to let a screen reader reach ABA's window: the
// first-run screen's hint is inside that window, which a screen reader
// can't reach until then (the third re-check).
func screenReaderHint() {
	if line := screenReaderLine(paths.ScreenReaderFile()); line != "" && !jsonMode {
		fmt.Println(ui.Dim.Render(line))
	}
}

// screenReaderLine is that hint for the switch file f ("" when there's no
// switch on this system, or it's on).
func screenReaderLine(f string) string {
	if f == "" {
		return ""
	}
	if _, err := os.Lstat(f); err == nil {
		return ""
	}
	return "Using a screen reader? ABA's window keeps them out until you run: sudo aba screen-reader on (then restart ABA)."
}
