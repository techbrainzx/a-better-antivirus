package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
)

func accountsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "accounts [id on|off]",
		Short: "Choose which local accounts get baits",
		Args: func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				return nil
			}
			if len(args) != 2 || !config.ValidAccountID(args[0]) || (args[1] != "on" && args[1] != "off") {
				return fmt.Errorf("run aba accounts to see account IDs, then aba accounts <id> on or off")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			st, err := config.LoadState()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				choices := st.AccountChoices(cfg)
				for _, a := range choices {
					label := "off"
					switch {
					case a.Skipped != "":
						label = "skipped (" + a.Skipped + ")"
					case a.RemovalFailed:
						label = "removal incomplete, retry pending"
					case a.Pending && !a.On:
						label = "removal pending"
					case a.Pending:
						label = "pending"
					case a.On:
						label = fmt.Sprintf("on · %d baits", a.Count)
					}
					fmt.Printf("%s  %s  %s\n", a.ID, a.Name, label)
				}
				setDetails(map[string]any{"accounts": choices})
				return nil
			}
			_, err = setAccount(cfg, st, args[0], args[1] == "on")
			if err != nil {
				return err
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			if err := install.Reload(); err != nil {
				return err
			}
			fmt.Println("Account settings saved. The service will check the baits.")
			return nil
		},
	}
}

func setAccount(cfg *config.Config, st *config.State, id string, on bool) (string, error) {
	for sid, a := range st.Accounts {
		if sid == "" || config.AccountID(sid) != id || a.Skipped != "" {
			continue
		}
		if on {
			delete(cfg.AccountsOff, sid)
		} else {
			if cfg.AccountsOff == nil {
				cfg.AccountsOff = map[string]bool{}
			}
			cfg.AccountsOff[sid] = true
		}
		return sid, nil
	}
	return "", fmt.Errorf("the account is unavailable or the profile is unsuitable")
}

// Prefer a local bait for the session running Setup. Never test with a
// file that belongs to someone else when this profile has a test target.
func testBait(st *config.State, sid string) string {
	_, known := st.Accounts[sid]
	best, score := "", -1
	for key, b := range st.Baits {
		if b == nil || (b.Status != "" && b.Status != "ok") {
			continue
		}
		points := 0
		if b.Owner == sid || (b.Owner == "" && sid == st.Protected) {
			points = 10
		} else if known {
			continue
		}
		switch config.CatalogBaitID(key) {
		case "desktop-passwords":
			points += 3
		case "documents-passwords":
			points += 2
		case "home-passwords":
			points++
		}
		for _, f := range b.Files {
			if f.Audit && f.Path != "" && (points > score || points == score && f.Path < best) {
				best, score = f.Path, points
			}
		}
	}
	return best
}
