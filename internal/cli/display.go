package cli

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/vulnix0x4/a-better-antivirus/internal/displayprefs"
)

func displayCmd() *cobra.Command {
	return displayCommands(func() (string, error) {
		if runtime.GOOS == "windows" {
			if err := requireAdmin(); err != nil {
				return "", err
			}
		} else if os.Geteuid() == 0 {
			return "", errors.New("run this command as the desktop user without sudo")
		}
		return displayprefs.File(), nil
	})
}

func displayCommands(location func() (string, error)) *cobra.Command {
	c := &cobra.Command{Use: "display", Short: "Back up or restore the app's theme, colours, language and text size"}
	var confirm string
	export := &cobra.Command{Use: "export", Short: "Print a portable display code", Args: cobra.NoArgs}
	restore := &cobra.Command{Use: "restore CODE", Short: "Preview a display code, then repeat with the confirmation shown", Args: cobra.ExactArgs(1)}
	restore.Flags().StringVar(&confirm, "confirm", "", "confirmation from this preview")
	export.RunE = func(cmd *cobra.Command, _ []string) error {
		path, err := location()
		if err != nil {
			return err
		}
		p, err := displayprefs.Load(path)
		if err != nil {
			return errors.New("could not read the saved display settings")
		}
		fmt.Fprintln(cmd.OutOrStdout(), p.Code())
		return nil
	}
	restore.RunE = func(cmd *cobra.Command, args []string) error {
		want, err := displayprefs.Parse(args[0])
		if err != nil {
			return err
		}
		path, err := location()
		if err != nil {
			return err
		}
		before, err := displayprefs.Load(path)
		if err != nil {
			return errors.New("could not read the saved display settings")
		}
		if before == want {
			fmt.Fprintln(cmd.OutOrStdout(), "These display settings are already saved.")
			return nil
		}
		// Bind the confirmation to both sides of the preview. Generic --yes
		// and --json never consent to restoring a backup.
		token := fmt.Sprintf("%x", sha256.Sum256([]byte(before.Code()+"\n"+want.Code())))[:16]
		if !cmd.Flags().Changed("confirm") {
			fmt.Fprintf(cmd.OutOrStdout(), "Theme   %s → %s\nColours %s → %s\nLanguage %s → %s\nText size %d%% → %d%%\n", before.Theme, want.Theme, before.Palette, want.Palette, before.Lang, want.Lang, before.Zoom, want.Zoom)
			fmt.Fprintf(cmd.OutOrStdout(), "Nothing saved. To restore, repeat this command with --confirm=%s\n", token)
			return nil
		}
		if confirm != token {
			return errors.New("display settings or code changed. Preview again without --confirm")
		}
		if err := displayprefs.Save(path, want); err != nil {
			return errors.New("could not save the display settings")
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Display settings saved. Close and reopen ABA to use them.")
		return nil
	}
	c.AddCommand(export, restore)
	return c
}
