package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// hideWait is how long `aba bait hide` waits for the service to change the
// file (it does it as it reloads: a moment).
var hideWait = 10 * time.Second

// baitHideCmd is `aba bait hide <id> [on|off]` (the app's "Hide" switch on
// the Baits page): a plain text bait in a folder you look at, hidden from
// the normal file view, or shown again. See baits/hidden.go.
func baitHideCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "hide <id> [on|off]",
		Short: "Hide a bait file from " + platform.FileManager + " (it stays a bait), or show it again",
		Long: "Hides one of the plain text baits in your Desktop, Documents or home folder from the normal file view: it\n" +
			"stays where it is, with its tripwire, so stealers that look through the folder still find it (a few skip\n" +
			"hidden files, which is why baits are shown unless you choose this). `off` shows it again. The choice is\n" +
			"kept: a bait you delete comes back hidden, and so does a replanted one.",
		Example: "  aba bait hide desktop-passwords\n  aba bait hide desktop-passwords off",
		Args:    cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			hide := true
			if len(args) == 2 {
				switch args[1] {
				case "on":
				case "off":
					hide = false
				default:
					return exitf("say on or off, not %q", args[1])
				}
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			id := args[0]
			if _, err := install.HideBait(cfg, id, hide); err != nil {
				if errors.Is(err, install.ErrNotHideable) {
					return exitf("%v", err)
				}
				return err
			}
			// The service changes the file (the CLI never touches a planted
			// bait): it does as it reloads. Then this looks, from the files'
			// metadata only.
			rerr := install.Reload()
			applied := rerr == nil && waitHidden(id, hide)
			setDetails(map[string]any{"id": id, "hidden": hide, "applied": applied})
			name := id
			if st, _ := config.LoadState(); st != nil && st.Baits[id] != nil {
				name = st.Baits[id].Name
			}
			switch {
			case applied && hide:
				fmt.Println(ui.Good.Render(ui.IconOK) + " " + name + " is hidden: " + platform.FileManager + " won't show it, but it's still a bait where it was.")
			case applied:
				fmt.Println(ui.Good.Render(ui.IconOK) + " " + name + " is shown again.")
			case rerr != nil:
				fmt.Println(ui.Warn.Render("!") + " " + ui.Plain.Render("Saved. ABA's service isn't running, so the file changes once it is ("+rerr.Error()+")."))
			default:
				fmt.Println(ui.Warn.Render("!") + " " + ui.Plain.Render("Saved. ABA changes the file at its next check (within 5 minutes): `aba doctor` says if it can't."))
			}
			return nil
		},
	}
}

// waitHidden waits until bait id's files are all hidden (or all shown), as
// the service makes them. A bait that isn't planted (waiting for macOS or
// Windows) counts as done: it's planted that way.
func waitHidden(id string, hide bool) bool {
	deadline := time.Now().Add(hideWait)
	for {
		st, err := config.LoadState()
		if err == nil {
			bs := st.Baits[id]
			if bs == nil {
				return true
			}
			if (hide && baits.HiddenAll(bs)) || (!hide && baits.ShownAll(bs)) {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}
