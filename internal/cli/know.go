package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// knowCmd is `aba know`: the lasting states the person told ABA they know
// about (Windows Defender off on purpose), which are then quiet facts
// instead of "Needs a look" until they change (config/known.go). The
// app's "I know, it's on purpose" and Settings' "Tell me again".
func knowCmd() *cobra.Command {
	var again bool
	c := &cobra.Command{
		Use:   "know [<key> <state>]",
		Short: "Things you told ABA you know about (\"I know, it's on purpose\")",
		Long: "Some things ABA points out are a choice, not a fault (Windows Defender switched off on purpose, another program using a port a trap wanted). " +
			"`aba know <key> <state>` says you know about one, exactly as it is now: ABA stops pointing it out, and speaks again as soon as it changes. " +
			"`aba know --again <key>` takes that back.",
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return listKnown()
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			key := args[0]
			if again {
				if len(args) != 1 || !config.ValidKnown(key, "x") {
					return exitf("say which one: `aba know --again <key>` (`aba know` lists them)")
				}
				found := false
				if err := config.UpdateState(func(st *config.State) error {
					found = st.Unknow(key)
					return nil
				}); err != nil {
					return err
				}
				if !found {
					fmt.Println(ui.Good.Render(ui.IconOK) + " nothing to take back: ABA wasn't keeping quiet about " + key)
					return nil
				}
				fmt.Println(ui.Good.Render(ui.IconOK) + " ABA will point it out again while it's the case")
				return install.Reload()
			}
			if len(args) != 2 || !config.ValidKnown(key, args[1]) {
				return exitf("say which one and what it is now: `aba know <key> <state>` (`aba know` lists them)")
			}
			ok := false
			if err := config.UpdateState(func(st *config.State) error {
				ok = st.Know(key, args[1], time.Now())
				return nil
			}); err != nil {
				return err
			}
			if !ok {
				return exitf("that isn't the case any more (it changed, or was put right): nothing to keep quiet about")
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " ABA won't point it out again while it stays as it is; if it changes, ABA tells you")
			return install.Reload()
		},
	}
	c.Flags().BoolVar(&again, "again", false, "take back an \"I know\": ABA points it out again")
	return c
}

// listKnown prints what ABA keeps quiet about, and what it could.
func listKnown() error {
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	list := st.KnownList()
	setDetails(list)
	open := 0
	for _, h := range st.Health {
		if h.Key != "" && h.Bad() {
			if open == 0 {
				fmt.Println("Pointed out now (`aba know <key> <state>` if it's on purpose):")
			}
			open++
			fmt.Printf("  %s %s %s: %s\n", ui.Warn.Render("!"), h.Key, h.State, h.Name+": "+h.Detail)
		}
	}
	if len(list) == 0 {
		if open == 0 {
			fmt.Println(ui.Good.Render(ui.IconOK) + " nothing you told ABA you know about")
		}
		return nil
	}
	fmt.Println("You told ABA you know about (`aba know --again <key>` to hear about it again):")
	for _, k := range list {
		fmt.Printf("  %s %s %s: %s (since %s)\n", ui.Dim.Render("·"), k.Key, k.State, k.Name+": "+k.Detail, k.Since.Local().Format("Jan 2 15:04"))
	}
	return nil
}
