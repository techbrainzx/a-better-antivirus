package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// learningRemoved is the note for --learning (and Setup's /LEARNING=):
// still taken, and ignored.
const learningRemoved = "--learning is ignored: learning mode was removed. To trust several of your own apps at once, tick them in the app's History, or run `aba trust <alert-id> <alert-id>…`."

type installFlags struct {
	yes        bool
	preset     string
	learning   bool // --learning was given (learning mode was removed: taken and ignored)
	baits      []string
	autoUpdate bool
	keep       bool
	setUpdate  bool   // --auto-update was given
	user       string // --user: whom to protect (an administrator's choice; see install.Person)
}

func theme() *huh.Theme { return ui.Theme() }

func installCmd() *cobra.Command { return newInstallCmd(checkAndInstall) }

func checkAndInstall(f installFlags) error {
	return runInstall(false, f)
}

// What setup does first, in this order (variables for the tests): stop
// ABA's running service (install.StopForSetup), and only then look at the
// person's account and folders: whom it protects (install.Person) and
// which baits fit (baits.Plan lists their browsers' profile folders). An
// older version's service judges a newer setup as a stranger, so nothing of
// the person's is read while it runs (test 2026-12-14, U1).
var (
	setupStop       = install.StopForSetup
	setupPerson     = install.Person
	setupPlan       = func(u config.UserInfo) []baits.Availability { return baits.Plan(u, install.OurBaits(u.SID)) }
	setupStart      = install.StartAfterSetup
	setupStatus     = svcctl.Status
	setupLoadConfig = config.LoadConfig
	setupRan        bool // (the steps started: they start the service themselves)
	setupStopped    bool // (setup stopped the running service: it must come back)
)

// setupBegin is setupLooks, then, when setup is to wait for the person's
// answers (asks), ABA's service started again at once: it isn't kept off
// while the questions wait (re-check 3: `aba configure` left open was ABA
// off). The steps stop it again only to write its files (their "Stopping
// the running service"), and start it after. stopped: still stopped.
func setupBegin(user string, asks bool) (ch install.Choice, plan []baits.Availability, stopped bool, err error) {
	ch, plan, stopped, err = setupLooks(user)
	if stopped {
		setupStopped = true
		startSetupGuard()
	}
	if err == nil && stopped && asks {
		if serr := setupStart(); serr == nil {
			stopped = false
		}
	}
	return ch, plan, stopped, err
}

// setupRestart, deferred by setup, starts ABA's service again when setup
// stopped it and then ended before its steps, or with a step failed (the
// steps start it themselves when they end well).
func setupRestart(err *error) {
	if setupStopped && (*err != nil || !setupRan) {
		startIfStopped(setupStatus, setupStart)
	}
}

// setupLooks stops the running service, then finds whom setup protects and
// the baits that fit them. stopped: it stopped a running service.
func setupLooks(user string) (ch install.Choice, plan []baits.Availability, stopped bool, err error) {
	if stopped, err = setupStop(); err != nil {
		return ch, nil, false, err
	}
	// Whom it protects (the person at this computer, or whom ABA protects
	// already: see install.Person), so the questions fit their folders.
	if ch, err = setupPerson(user); err != nil {
		return ch, nil, stopped, err
	}
	return ch, setupPlan(ch.User), stopped, nil
}

// newInstallCmd is `aba install`, handing its parsed flags to run.
func newInstallCmd(run func(installFlags) error) *cobra.Command {
	var f installFlags
	c := &cobra.Command{
		Use:   "install",
		Short: "Set it up, or repair it",
		Long:  "Installs A Better Antivirus with a guided setup. Run it again any time to repair or change settings.",
		Example: "  aba install\n" +
			"  aba install --yes --preset balanced\n" +
			"  aba install --yes --auto-update=false\n" +
			"  aba install --yes --keep-settings\n" +
			"  aba install --yes --keep-settings --user alex",
		RunE: func(cmd *cobra.Command, args []string) error {
			if os.Geteuid() == 0 {
				handOver(Version) // (a newer package's copy sets itself up)
			}
			f.setUpdate = cmd.Flags().Changed("auto-update")
			f.learning = cmd.Flags().Changed("learning")
			return run(f)
		},
	}
	c.Flags().BoolVarP(&f.yes, "yes", "y", false, "non-interactive: use defaults and flags")
	c.Flags().StringVar(&f.user, "user", "", "the account to protect (default: the person at this computer; once set up, ABA keeps protecting the same account unless this names another)")
	c.Flags().StringVar(&f.preset, "preset", "balanced", "alert | balanced | strict (after installation, review Strict in the app under Settings > Protection)")
	// --learning N: learning mode was removed; still taken (scripts and
	// older instructions pass it) and ignored.
	var learningDays int
	c.Flags().IntVar(&learningDays, "learning", 0, "")
	c.Flags().MarkHidden("learning")
	c.Flags().StringSliceVar(&f.baits, "baits", nil, "bait IDs to plant (default: recommended); see `aba bait catalog`")
	c.Flags().BoolVar(&f.autoUpdate, "auto-update", true, "install new signed releases automatically (--auto-update=false to turn off)")
	c.Flags().BoolVar(&f.keep, "keep-settings", false, "with --yes, when ABA is already installed: repair or upgrade it and keep every setting (the other flags then only count on a first install)")
	return c
}

func configureCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "configure",
		Short: "Change baits, response and updates",
		RunE:  func(cmd *cobra.Command, args []string) error { return runInstall(true, installFlags{}) },
	}
}

func runInstall(reconfigure bool, f installFlags) (err error) {
	if err := requireAdmin(); err != nil {
		return err
	}
	// A first install reads no settings from a data folder it can't show
	// an earlier ABA made (install.FreshDataDir): before anything is read.
	fresh, err := install.FreshDataDir()
	if err != nil {
		return err
	}
	// Whom it protects, after the running service is stopped (setupBegin:
	// the person at this computer, or whom ABA protects already).
	ch, plan, _, err := setupBegin(f.user, !f.yes)
	if err != nil {
		return err
	}
	// (Armed by the first stop, whatever came after: ended before its
	// steps, or a step failed after the steps' own stop; re-check 4. A
	// kill is the guard's: startSetupGuard.)
	defer setupRestart(&err)
	u := ch.User
	existing, err := setupLoadConfig()
	if err != nil && !errors.Is(err, config.ErrNotInstalled) {
		return fmt.Errorf("could not read your current settings: %w", err)
	}

	fmt.Println()
	fmt.Println(ui.Banner("setup"))
	fmt.Println()
	if fresh != "" {
		fmt.Println(ui.Warn.Render("!") + " " + fresh)
		fmt.Println()
	}
	if f.learning {
		fmt.Println(ui.Dim.Render(learningRemoved))
		fmt.Println()
	}

	var o install.Options
	if f.yes && f.keep && existing != nil {
		// What "Keep my settings" does in the guided setup, without the questions.
		o = ui.KeepOptions(ui.WizardInput{User: u, Plan: plan, Existing: existing})
	} else if f.yes {
		o = install.Options{Preset: f.preset, CleanRecent: true, AutoUpdate: f.autoUpdate}
		want := map[string]bool{}
		for _, id := range f.baits {
			want[strings.TrimSpace(id)] = true
		}
		for _, a := range plan {
			if a.Available && ((len(want) == 0 && a.Spec.Default) || want[a.Spec.ID]) {
				o.Baits = append(o.Baits, a.Spec.ID)
			}
		}
		if existing != nil {
			for _, b := range existing.Baits {
				if b.Path != "" {
					o.CustomBaits = append(o.CustomBaits, b.Path)
				}
			}
		}
	} else {
		if !ui.IsTTY() {
			return exitf("no terminal for the interactive setup; use `aba install --yes`")
		}
		var ok bool
		o, ok, err = ui.RunWizard(ui.WizardInput{User: u, Plan: plan, Existing: existing, Change: reconfigure})
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println(ui.Dim.Render("Cancelled. Nothing was changed."))
			return nil
		}
	}

	o.Version = Version
	o.User = f.user
	o.Existing = existing != nil
	fmt.Println()
	title := "Setting up A Better Antivirus"
	if existing != nil {
		title = "Updating your setup"
	}
	setupRan = true
	if err := ui.RunSteps(title, install.Steps(o)); err != nil {
		return err
	}
	fmt.Println()
	fmt.Println(doneCard(existing == nil))
	if f.yes || !ui.IsTTY() {
		return nil
	}
	fmt.Println()
	run := true
	if err := huh.NewConfirm().Title("Want to see it catch something?").
		Description("A harmless copy of ABA in " + platform.TempFolder + " reads a bait, the way a stealer would.\n" +
			words.testNothingLeaves).
		Affirmative("Run the safe test").Negative("Not now").Value(&run).WithTheme(theme()).Run(); err != nil || !run {
		fmt.Println(ui.Hint("Any time:", "aba test"))
		return nil
	}
	fmt.Println()
	return runTest()
}

// doneCard is the "you're protected" summary at the end of setup, built from
// what was actually saved.
func doneCard(first bool) string {
	cfg, err := config.LoadConfig()
	if err != nil {
		return ui.Good.Render(ui.IconOK) + " A Better Antivirus is installed."
	}
	st, _ := config.LoadState()
	sec, _ := config.LoadSecrets()
	return renderDoneCard(cfg, st, sec, first)
}

// waitingLine says how many baits wait for Full Disk Access (baits.Wait).
func waitingLine(st *config.State) string {
	if names := baits.WaitingNames(st); len(names) > 0 {
		return rowDetail + fmt.Sprintf("%d more waiting (aba doctor)", len(names))
	}
	return ""
}

func renderDoneCard(cfg *config.Config, st *config.State, sec *config.Secrets, first bool) string {
	w := min(ui.Width()-2, 84)
	inner := w - 6

	active := 0
	if st != nil {
		for _, b := range st.Baits {
			if b.Status != "retired" {
				active++
			}
		}
	}
	head := "You're protected."
	if !first {
		head = "All set. You're protected."
	}
	rows := [][2]string{
		{"Baits", fmt.Sprintf(words.watchedBy, active) + waitingLine(st)},
		{"Response", cfg.PresetName() + rowDetail + responseLine(cfg)},
	}
	if cfg.AutoUpdate {
		rows = append(rows, [2]string{"Updates", "automatic" + rowDetail + "signed releases only"})
	} else {
		rows = append(rows, [2]string{"Updates", "manual" + rowDetail + ui.Code.Render("aba update")})
	}

	body := []string{
		ui.Good.Bold(true).Render(ui.IconOK+" ") + ui.Bold.Render(head),
		"",
		ui.KV(fitRows(rows, inner)),
		"",
		ui.Cmd([][2]string{
			{"aba test", "watch it catch a harmless fake stealer"},
			{"aba", "live dashboard: health and alerts"},
			{"aba doctor", "check that everything is armed"},
		}),
		"",
		ui.Callout("Don't open the bait files yourself: that counts as a read. To look at one safely: "+ui.Code.Render("aba bait show <id>"), inner),
	}
	card := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(ui.Leaf).Padding(1, 2).Width(w)
	return card.Render(strings.Join(body, "\n")) + "\n" + ui.Fainter.Render("  New terminal windows have the aba command on their PATH.")
}

// rowDetail parts a card row's value from its faint detail ("Balanced
// (recommended)" · "critical: frozen and cut off the internet"): see fitRows.
const rowDetail = "\x1f"

// fitRows lays out the card's rows in width columns: a value and its faint
// detail on one line when they fit ("value  ·  detail"), else the detail on
// a line of its own under the value, wrapped there (never one word left
// over on a line by itself, as "internet" was in a narrow terminal).
func fitRows(rows [][2]string, width int) [][2]string {
	keyW := 0
	for _, r := range rows {
		keyW = max(keyW, lipgloss.Width(r[0]))
	}
	valW := max(width-keyW-2, 20)
	out := make([][2]string, len(rows))
	for i, r := range rows {
		main, detail, ok := strings.Cut(r[1], rowDetail)
		if lipgloss.Width(main) > valW {
			main = wrapEven(main, valW)
		}
		v := main
		switch {
		case !ok:
		case !strings.Contains(main, "\n") && lipgloss.Width(main+"  ·  "+detail) <= valW:
			v = main + ui.Fainter.Render("  ·  ") + faintText(detail)
		default:
			v = main + "\n" + faintText(wrapEven(detail, valW))
		}
		out[i] = [2]string{r[0], v}
	}
	return out
}

// faintText is s faint, line by line, unless it's styled already (a
// command to type).
func faintText(s string) string {
	if strings.Contains(s, "\x1b[") {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = ui.Fainter.Render(l)
	}
	return strings.Join(lines, "\n")
}

// wrapEven wraps plain text s at width w, never leaving one word alone on
// its last line (it takes the word before along). Styled text is wrapped
// as it comes.
func wrapEven(s string, w int) string {
	if strings.Contains(s, "\x1b[") {
		return lipgloss.NewStyle().Width(w).Render(s)
	}
	var lines [][]string
	n := 0
	for _, word := range strings.Fields(s) {
		ww := lipgloss.Width(word)
		if len(lines) == 0 || n+1+ww > w {
			lines = append(lines, []string{word})
			n = ww
			continue
		}
		lines[len(lines)-1] = append(lines[len(lines)-1], word)
		n += 1 + ww
	}
	if k := len(lines); k > 1 && len(lines[k-1]) == 1 && len(lines[k-2]) > 2 {
		prev := lines[k-2]
		lines[k-1] = append([]string{prev[len(prev)-1]}, lines[k-1]...)
		lines[k-2] = prev[:len(prev)-1]
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.Join(l, " ")
	}
	return strings.Join(out, "\n")
}

// responseLine says in a few words what happens to a critical reader.
func responseLine(cfg *config.Config) string {
	acts := cfg.Responses[config.TierCritical]
	switch {
	case len(acts) == 0:
		return "alerts only, never acts"
	case config.Has(acts, config.ActionIsolate):
		return "critical: frozen, " + platform.PC + " cut off the network"
	case config.Has(acts, config.ActionKill):
		return "critical: killed"
	case config.Has(acts, config.ActionFreeze) && config.Has(acts, config.ActionBlockProgram):
		return "critical: frozen and cut off the internet"
	case config.Has(acts, config.ActionFreeze):
		return "critical: frozen"
	}
	return "critical: blocked"
}

func uninstallCmd() *cobra.Command {
	var purge, yes, fromApp, skipped bool
	var reviewed string
	c := &cobra.Command{
		Use:   "uninstall",
		Short: words.uninstallShort,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			fmt.Println()
			fmt.Println(ui.Banner("uninstall"))
			var links []string
			if !fromApp {
				links = install.BeaconLinks()
			} else if err := beaconReviewHolds(reviewed, skipped); err != nil {
				return err
			}
			if !jsonMode && ui.IsTTY() {
				fmt.Println("Back up your personal data before removal. Removing ABA also removes local bait wallet keys.")
				if len(links) > 0 {
					fmt.Println("Save these links privately before removing ABA. Open each one to turn its token off.")
					for _, link := range links {
						fmt.Println("  " + link)
					}
					links = nil
				}
			}
			fmt.Println()
			if !yes && ui.IsTTY() {
				ok := false
				desc := words.uninstallDesc
				if purge {
					desc += "\nYou requested deletion of history and logs. Back up any data you need first."
				} else {
					desc += "\nYou did not request history deletion. Back up any history, evidence or quarantined files you need first."
				}
				huh.NewConfirm().Title("Uninstall A Better Antivirus?").Description(desc).Affirmative("Uninstall").Negative("Cancel").Value(&ok).WithTheme(theme()).Run()
				if !ok {
					fmt.Println(ui.Dim.Render("Cancelled. Nothing was changed."))
					return nil
				}
				fmt.Println()
			}
			if fromApp {
				// Leave the calling app open to report the outcome.
				install.SpareCallingApp()
			}
			if err := ui.RunSteps("Removing A Better Antivirus", install.UninstallSteps(purge)); err != nil {
				return err
			}
			fmt.Println("\n" + ui.Good.Render(ui.IconOK) + " " + ui.Bold.Render("A Better Antivirus is uninstalled."))
			if len(links) > 0 {
				if jsonMode {
					// Preserve the JSON contract for non-app CLI clients.
					setDetails(map[string]any{"canaryLinks": links})
				} else {
					fmt.Println("\n" + ui.Warn.Render("!") + " Your bait tokens still alert until you turn them off. Open each link (and keep them to yourself):")
					for _, l := range links {
						fmt.Println("  " + l)
					}
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&purge, "purge", false, "also delete alert history and logs")
	c.Flags().BoolVarP(&yes, "yes", "y", false, "don't ask for confirmation")
	c.Flags().BoolVar(&fromApp, "from-app", false, "asked for in the ABA app (which stays open to show what's left to do)")
	c.Flags().MarkHidden("from-app")
	c.Flags().StringVar(&reviewed, "reviewed-canaries", "", "the canary token set the app's review showed (its revision)")
	c.Flags().MarkHidden("reviewed-canaries")
	c.Flags().BoolVar(&skipped, "skip-canary-review", false, "the person chose to remove ABA without the canary links")
	c.Flags().MarkHidden("skip-canary-review")
	return c
}

// loadBeaconTokens reads the bait tokens now (a var: tests replace it).
var loadBeaconTokens = func() ([]config.BeaconToken, error) {
	sec, err := config.LoadSecrets()
	if err != nil {
		return nil, err
	}
	return sec.Beacon.Tokens, nil
}

// beaconReviewHolds checks, at the moment of removal, that the bait tokens
// are still the set the app's review showed (E14): settings may have changed
// while the removal dialog was open. A deliberate skip is its own decision.
func beaconReviewHolds(reviewed string, skipped bool) error {
	if skipped {
		return nil
	}
	tokens, err := loadBeaconTokens()
	if err != nil {
		return exitf("review your bait tokens in the app before removal")
	}
	if len(tokens) == 0 {
		return nil
	}
	if reviewed == "" {
		return exitf("review your bait tokens in the app before removal")
	}
	if reviewed != config.BeaconRevision(tokens) {
		setDetails(map[string]any{"canaryChanged": true})
		return exitf("your bait tokens changed since you reviewed them: review them again before removal")
	}
	return nil
}
