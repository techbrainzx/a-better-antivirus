package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// experimentCmd is `aba experiment`: switches for experiments, each off
// unless switched on, tried in the test before it ships. Hidden from help.
func experimentCmd() *cobra.Command {
	c := &cobra.Command{
		Use:    "experiment",
		Short:  "Switch experiments on or off (lab use)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			fmt.Println(baits.InnerDiscord + ": " + onOff(cfg.Experiments.DiscordInnerBait))
			return nil
		},
	}
	c.AddCommand(&cobra.Command{
		Use:   baits.InnerDiscord + " [on|off]",
		Short: "A bait inside your real Discord's login folder, listed first",
		Long: "Plants one fake file inside the real Discord's login folder (Local Storage\\leveldb) of each\n" +
			"Discord app each protected person has (Discord, PTB, Canary; on Linux the Flatpak and Snap ones\n" +
			"too), named so that it lists before Discord's own files. A token grabber that reads the folder\n" +
			"file by file opens it first and is frozen there. Discord itself never opens it (its name isn't one\n" +
			"of Discord's storage files); if Discord deletes it, ABA plants it again, less and less often.\n" +
			"Off: exactly the files ABA planted are removed.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				fmt.Println("The Discord inner bait experiment is " + onOff(cfg.Experiments.DiscordInnerBait) + ".  " + ui.Hint("Change:", "aba experiment "+baits.InnerDiscord+" on|off"))
				return printInner()
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.Experiments.DiscordInnerBait = true
			case "off":
				cfg.Experiments.DiscordInnerBait = false
			default:
				return exitf("use `aba experiment %s on` or `off`", baits.InnerDiscord)
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			if cfg.Experiments.DiscordInnerBait {
				fmt.Println(ui.Good.Render(ui.IconOK) + " Discord inner bait on" + ui.Dim.Render(": the service plants it where Discord is installed, within a minute"))
			} else {
				fmt.Println(ui.Good.Render(ui.IconOK) + " Discord inner bait off" + ui.Dim.Render(": the service removes the files it planted"))
			}
			return install.Reload()
		},
	})
	return c
}

func onOff(on bool) string {
	if on {
		return ui.Good.Render("on")
	}
	return ui.Bad.Render("off")
}

// printInner lists the inner baits on record: where, whether each lists
// first in its folder now, and how often it was planted again.
func printInner() error {
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	var ids []string
	for id, bs := range st.Baits {
		if baits.IsInner(id) && bs != nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		fmt.Println(ui.Dim.Render("None planted."))
		return nil
	}
	for _, id := range ids {
		bs := st.Baits[id]
		where, first := "(no file)", "no"
		if len(bs.Files) > 0 {
			where = bs.Files[0].Path
			if baits.InnerFirst(bs) {
				first = "yes"
			}
		}
		line := fmt.Sprintf("%s  %s  status %s  first in its folder: %s  planted again: %d", id, where, bs.Status, first, bs.Replants)
		if bs.StatusNote != "" {
			line += "  (" + bs.StatusNote + ")"
		}
		fmt.Println(line)
	}
	return nil
}
