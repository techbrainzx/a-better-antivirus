package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// agentsCmd is `aba agents [on|off]`: trust in AI coding agents (see
// classify's agents.go).
func agentsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "agents [on|off]",
		Short: "Trust AI coding agents (Claude Code, Codex, OpenCode, Cursor…) going through your files",
		Long: "AI coding agents read and search your files, and so do the shells and tools they start: to ABA\n" +
			"that looks like a stealer going through your baits. ABA quietly notes file searches by recognized\n" +
			"agents, including verified OpenCode installations. Supported global npm launchers for Codex,\n" +
			"Claude Code, Gemini CLI and older OpenCode versions can trigger a warning when typed at a\n" +
			"terminal. Those searches can continue. Trust is on by default. Switch it off to have ABA\n" +
			"judge agents like any other program.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if len(args) == 0 {
				cfg, err := mustConfig()
				if err != nil {
					return err
				}
				state := ui.Good.Render("trusted")
				if cfg.NoAgentTrust {
					state = ui.Bad.Render("judged like any other program")
				}
				fmt.Println("AI coding agents are " + state + ".  " + ui.Hint("Change:", "aba agents on|off"))
				return nil
			}
			var off bool
			switch strings.ToLower(args[0]) {
			case "on":
			case "off":
				off = true
			default:
				return exitf("use `aba agents on` or `aba agents off`")
			}
			// Only this one setting changes, under the config lock: a
			// protection change saved in between is kept (E08).
			if err := config.UpdateProtection(func(c *config.Config) error {
				c.NoAgentTrust = off
				return nil
			}); err != nil {
				return err
			}
			return reportAgentsReload(strings.ToLower(args[0]), install.Reload())
		},
	}
}

// reportAgentsReload says what is true after the save: saved, and whether
// the service was asked to apply it now. A failed request isn't a failed
// change (it's saved; the service applies it when it next loads its
// settings), and it isn't "done" either.
func reportAgentsReload(state string, reloadErr error) error {
	setDetails(map[string]any{"saved": true, "reload": map[bool]string{true: "requested", false: "failed"}[reloadErr == nil]})
	if reloadErr != nil {
		fmt.Println(ui.Warn.Render("!") + " " + ui.Plain.Render("Trust in AI coding agents "+state+" is saved, but ABA's service couldn't be asked to apply it now ("+reloadErr.Error()+"). It applies once the service loads its settings again; run `aba agents "+state+"` to try again."))
		return nil
	}
	fmt.Println(ui.Good.Render(ui.IconOK) + " Trust in AI coding agents " + state + " (saved; the service was asked to apply it)")
	return nil
}
