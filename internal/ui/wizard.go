package ui

import (
	"errors"
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"

	"github.com/charmbracelet/huh"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// WizardInput is what the wizard knows before asking.
type WizardInput struct {
	User     config.UserInfo
	Plan     []baits.Availability
	Existing *config.Config // nil on first install
	Change   bool           // `aba configure`: start on "Change settings"
}

// Setup modes. A first install offers Recommended or
// Customize (everything); a re-run offers Keep (repair/upgrade with the
// current settings) or Customize.
const (
	modeRecommended = "recommended"
	modeCustom      = "custom"
	modeKeep        = "keep"
)

// wizard is the setup form plus what turns its answers into install options.
type wizard struct {
	form   *huh.Form
	finish func() (install.Options, bool)
}

// RunWizard asks everything and returns install options. ok=false if cancelled.
func RunWizard(in WizardInput) (install.Options, bool, error) {
	w := newWizard(in)
	if err := w.form.Run(); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return install.Options{}, false, nil
		}
		return install.Options{}, false, err
	}
	o, ok := w.finish()
	return o, ok, nil
}

// KeepOptions is the "Keep my settings" answer without showing the form:
// what's installed now is repaired or upgraded in place, and nothing is asked
// (`aba install --yes --keep-settings`, which the setup program uses).
func KeepOptions(in WizardInput) install.Options {
	o, _ := newWizard(in).finish()
	if in.Existing != nil {
		// The form would ask an install from before automatic updates existed
		// whether it wants them. Nobody is being asked here, so nothing changes.
		o.AutoUpdate = in.Existing.AutoUpdate
	}
	return o
}

func newWizard(in WizardInput) *wizard {
	ex := in.Existing
	o := install.Options{CleanRecent: true, Preset: "balanced"}
	mode := modeRecommended
	if ex != nil {
		mode = modeKeep
		if in.Change {
			mode = modeCustom
		}
		o.Preset, o.CleanRecent = ex.Preset, ex.CleanRecent
		for _, b := range ex.Baits {
			if b.Path != "" {
				o.CustomBaits = append(o.CustomBaits, b.Path)
			}
		}
	}

	// ---- baits ----
	existing := map[string]bool{}
	if ex != nil {
		for _, b := range ex.Baits {
			existing[b.ID] = true
		}
	}
	formW := min(Width()-2, 96)
	var opts []huh.Option[string]
	var skipped []string
	nameW := 0
	for _, a := range in.Plan {
		if a.Available && len(a.Spec.Name) > nameW {
			nameW = len(a.Spec.Name)
		}
	}
	// One line per bait: name, then its note cut to what fits (border,
	// cursor and tick take 7 columns).
	noteW := formW - 7 - nameW - 2
	for _, a := range in.Plan {
		if !a.Available {
			skipped = append(skipped, a.Spec.Name+" ("+a.Reason+")")
			continue
		}
		pre := a.Spec.Default
		if ex != nil {
			// What you had, plus recommended baits that didn't exist yet when
			// you last went through setup.
			pre = existing[a.Spec.ID] || (a.Spec.Default && a.Spec.Since > ex.Version)
		}
		if pre {
			o.Baits = append(o.Baits, a.Spec.ID)
		}
		note := Fainter.Render(Truncate(a.Spec.Description, noteW))
		if a.Spec.Synced != nil && a.Spec.Synced(in.User) != "" {
			note = Warn.Render("syncs") + Fainter.Render(" · "+Truncate(a.Spec.Synced(in.User), noteW-8))
		} else if a.Spec.Caveat != "" {
			note = Warn.Render("opt-in") + Fainter.Render(" · "+Truncate(a.Spec.Caveat, noteW-9))
		}
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-*s  %s", nameW, a.Spec.Name, note), a.Spec.ID).Selected(pre))
	}
	baitsDesc := "Every one is fake and harmless. The recommended ones are already ticked."
	if len(skipped) > 0 {
		baitsDesc += "\n" + Fainter.Render("Left out so fake data never gets in the way of your real apps: "+strings.Join(skipped, ", ")+".")
	}

	// Baits in folders that sync to a cloud: the recommended setup asks once
	// whether to plant them there too (yes by default).
	syncNote, syncIDs := baits.SyncNote(in.Plan, in.User, o.Baits)
	plantSynced := true

	// ---- response ----
	var presetOpts []huh.Option[string]
	optW := 0
	for _, p := range config.Presets {
		optW = max(optW, len(p.Name))
	}
	for _, p := range config.Presets {
		presetOpts = append(presetOpts, huh.NewOption(fmt.Sprintf("%-*s  ", optW, p.Name)+Fainter.Render(presetShort(p.ID)), p.ID))
	}
	presetOpts = append(presetOpts, huh.NewOption(fmt.Sprintf("%-*s  ", optW, "Custom")+Fainter.Render(presetShort("custom")), "custom"))
	var warnActs, critActs []string
	if ex != nil && ex.Preset == "custom" {
		for _, a := range ex.Responses[config.TierWarn] {
			warnActs = append(warnActs, string(a))
		}
		for _, a := range ex.Responses[config.TierCritical] {
			critActs = append(critActs, string(a))
		}
	} else {
		critActs = []string{string(config.ActionFreeze), string(config.ActionBlockProgram)}
	}
	actionOpts := func() []huh.Option[string] {
		var out []huh.Option[string]
		for _, a := range config.AllActions {
			out = append(out, huh.NewOption(a.Describe(), string(a)))
		}
		return out
	}

	cleanRecent := o.CleanRecent
	// Configs from before auto-update existed haven't chosen yet: suggest on.
	updateUnasked := ex != nil && ex.Version < 2
	autoUpdate := ex == nil || updateUnasked || ex.AutoUpdate
	confirm := true

	custom := func() bool { return mode == modeCustom }
	// ---- the intro ----
	var intro *huh.Note
	var modeSel *huh.Select[string]
	if ex == nil {
		intro = huh.NewNote().Title("Let's set up your tripwires").Description(noteText(
			"ABA plants fake passwords, wallets and app data around your " + platform.PC + ". Nothing legitimate ever reads them, so when something does, ABA freezes it, cuts its internet and tells you, before your real data leaves.\n\n" +
				Dim.Render("Protecting ") + Plain.Render(in.User.Name) + Dim.Render("  ·  "+in.User.Profile)))
		modeSel = huh.NewSelect[string]().Title("How would you like to set it up?").Options(
			huh.NewOption("Recommended  "+Fainter.Render(fmt.Sprintf("%d baits · Balanced response · a few quick questions", len(o.Baits))), modeRecommended),
			huh.NewOption("Customize    "+Fainter.Render("pick baits, response, and updates"), modeCustom),
		).Value(&mode)
	} else {
		intro = huh.NewNote().Title("Change your setup").Description(noteText(
			"A Better Antivirus is already installed for " + Plain.Render(in.User.Name) + ".\n" +
				Dim.Render("Your alerts, trusted programs and planted baits are kept either way.")))
		modeSel = huh.NewSelect[string]().Title("What would you like to do?").Options(
			huh.NewOption("Keep my settings  "+Fainter.Render("repair or upgrade the install, change nothing"), modeKeep),
			huh.NewOption("Change settings   "+Fainter.Render("baits, response, and updates"), modeCustom),
		).Value(&mode)
	}

	form := huh.NewForm(
		huh.NewGroup(intro, modeSel),

		huh.NewGroup(
			huh.NewConfirm().Title("Plant decoys in the folders that sync to the cloud too?").Description(syncNote).
				Affirmative("Yes, plant them").Negative("No, leave those folders out").Value(&plantSynced),
		).WithHideFunc(func() bool { return mode != modeRecommended || syncNote == "" }),

		huh.NewGroup(
			huh.NewMultiSelect[string]().Title("Which baits should ABA plant?").Description(baitsDesc).
				Options(opts...).Height(min(len(opts)+2, 14)).Value(&o.Baits).
				Validate(func(v []string) error {
					if len(v) == 0 {
						return errors.New("pick at least one bait")
					}
					return nil
				}),
		).WithHideFunc(func() bool { return !custom() }),

		huh.NewGroup(
			huh.NewSelect[string]().Title("What should happen when something takes the bait?").
				DescriptionFunc(func() string { return presetDetail(o.Preset) }, &o.Preset).
				Options(presetOpts...).Value(&o.Preset),
		).WithHideFunc(func() bool { return !custom() }),

		huh.NewGroup(
			huh.NewMultiSelect[string]().Title("For SUSPICIOUS readers").Description("Signed apps in user folders, scripting runtimes, Windows programs.").Options(actionOpts()...).Value(&warnActs),
			huh.NewMultiSelect[string]().Title("For CRITICAL readers").Description("Unsigned programs in Temp/AppData/Downloads, script hosts, anything that sweeps several apps' data.").Options(actionOpts()...).Value(&critActs),
		).WithHideFunc(func() bool { return !custom() || o.Preset != "custom" }),

		huh.NewGroup(
			huh.NewConfirm().Title("Keep baits out of your Recent files?").
				Description("If you open a bait yourself, Windows lists it under Recent files, and apps like Copilot then read it. ABA removes those shortcuts automatically.").
				Affirmative("Yes").Negative("No").Value(&cleanRecent),
		).WithHideFunc(func() bool { return !custom() }),

		huh.NewGroup(
			huh.NewConfirm().Title("Keep A Better Antivirus up to date automatically?").
				Description("Once a day it checks ABA's update site and installs a new version, but only if the release is signed with ABA's release key and the download matches its signed checksum.").
				Affirmative("Yes, automatically").Negative("No, I'll update myself").Value(&autoUpdate),
		).WithHideFunc(func() bool { return mode == modeKeep && !updateUnasked }),

		huh.NewGroup(
			huh.NewNote().Title("Ready").DescriptionFunc(func() string {
				return noteText(reviewSummary(mode, len(o.Baits)+len(o.CustomBaits), o.Preset, autoUpdate))
			}, []any{&mode, &o.Baits, &o.Preset, &autoUpdate, &warnActs}),
			huh.NewConfirm().Title(map[bool]string{true: "Go ahead?", false: "Install A Better Antivirus?"}[ex != nil]).
				Affirmative(map[bool]string{true: "Apply", false: "Install"}[ex != nil]).Negative("Cancel").Value(&confirm),
		),
	).WithTheme(Theme()).WithKeyMap(KeyMap()).WithShowHelp(true).WithWidth(formW)

	finish := func() (install.Options, bool) {
		if !confirm {
			return o, false
		}
		if mode == modeKeep && ex != nil {
			// Same settings as now; only the install itself is redone.
			if ex.Preset == "custom" {
				o.Responses = ex.Responses
			}
			o.AutoUpdate = autoUpdate
			return o, true
		}
		if o.Preset == "custom" {
			o.Responses = map[config.Tier][]config.Action{}
			for _, a := range warnActs {
				o.Responses[config.TierWarn] = append(o.Responses[config.TierWarn], config.Action(a))
			}
			for _, a := range critActs {
				o.Responses[config.TierCritical] = append(o.Responses[config.TierCritical], config.Action(a))
			}
		}
		if mode == modeRecommended && !plantSynced {
			o.Baits = without(o.Baits, syncIDs)
		}
		o.CleanRecent = cleanRecent
		o.AutoUpdate = autoUpdate
		return o, true
	}
	return &wizard{form: form, finish: finish}
}

// presetDetail explains a response preset in plain words.
func presetDetail(id string) string {
	switch id {
	case "alert":
		return "Tell you, and nothing else. ABA never touches a process or the network."
	case "balanced":
		return "A critical reader (an unsigned program from Temp or Downloads, a script host, anything going through several apps' data) is frozen and cut off from the internet; the rest of your " + platform.PC + " stays online. Merely suspicious readers just alert you."
	case "strict":
		return "Critical readers are frozen and the whole " + platform.PC + " is cut off from the network until you say so. Suspicious readers are frozen too: expect to confirm a few of your own apps at first."
	case "custom":
		return "Choose what happens for suspicious and for critical readers yourself."
	}
	return ""
}

func reviewSummary(mode string, nBaits int, preset string, autoUpdate bool) string {
	if mode == modeKeep {
		s := "ABA will be reinstalled in place with your current settings:\n" +
			Fainter.Render("program files, the background service, Windows auditing and your baits are checked and repaired.")
		return s
	}
	name := map[string]string{"alert": "Alert only", "balanced": "Balanced", "strict": "Strict", "custom": "Custom"}[preset]
	rows := [][2]string{
		{"Baits", fmt.Sprintf("%d fake files and app profiles", nBaits)},
		{"Response", name + Fainter.Render("  ·  "+presetShort(preset))},
	}
	if autoUpdate {
		rows = append(rows, [2]string{"Updates", "automatic" + Fainter.Render("  ·  signed releases only")})
	} else {
		rows = append(rows, [2]string{"Updates", "manual" + Fainter.Render("  ·  ") + Code.Render("aba update")})
	}
	rows = append(rows, [2]string{"Installs to", paths.InstallDir()})
	return KV(rows)
}

func presetShort(id string) string {
	switch id {
	case "alert":
		return "alerts only, never acts"
	case "balanced":
		return "critical readers frozen and cut off"
	case "strict":
		return "critical: " + platform.PC + " isolated · suspicious: frozen"
	}
	return "your own choice of actions"
}

// noteText escapes text for a huh Note, which treats \ _ * and ` as markup
// (Windows paths and user names are full of them).
func noteText(s string) string {
	return strings.NewReplacer(`\`, `\\`, "_", `\_`, "*", `\*`, "`", "\\`").Replace(s)
}

// KeyMap is huh's default without type-to-filter (the lists are short, and
// the "/ filter" hint is just noise). Lists are ticked with Space (or x):
// the footer says Space, as the prompts do.
func KeyMap() *huh.KeyMap {
	k := huh.NewDefaultKeyMap()
	k.Select.Filter.SetEnabled(false)
	k.MultiSelect.Filter.SetEnabled(false)
	k.MultiSelect.Toggle.SetHelp("space", "tick")
	return k
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func without(xs, drop []string) []string {
	skip := map[string]bool{}
	for _, d := range drop {
		skip[d] = true
	}
	var out []string
	for _, x := range xs {
		if !skip[x] {
			out = append(out, x)
		}
	}
	return out
}
