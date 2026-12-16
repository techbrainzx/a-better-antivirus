package cli

import (
	"fmt"

	"github.com/charmbracelet/huh"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ScannerWarning is what "This is my scanner" says before it is saved:
// ABA can't tell a scan from a stealer reading everything by the reads
// alone (see trust's scanner.go), so the answer is only as safe as this.
const ScannerWarning = "Only say yes if you installed this scanner yourself and started this scan. A stealer reading everything looks the same to ABA until it changes a bait or connects to the internet."

// trustScanner is `aba trust --scanner <alert-id>`: "This is my scanner"
// (trust.ScannerRule). The rule is saved first, then the program runs
// again (as for "It's mine"); refused, nothing is done.
func trustScanner(id string) error {
	a, err := alerts.Load(id)
	if err != nil {
		return err
	}
	// It saves a rule and lets the held program run again: asked like every
	// other such answer (refused while someone is connected; step 12's gate).
	if err := respond.RefuseWhileConnected(a); err != nil {
		return err
	}
	if trust.ScannerOffer(a) {
		a = withFingerprint(a)
	}
	rule, why, _ := trust.ScannerRule(a)
	if why != "" {
		return exitf("not saved as your scanner: %s. To let it run this once: aba resume %s", why, alerts.ShortID(a.ID))
	}
	if !yesMode && ui.IsTTY() {
		ok := false
		huh.NewConfirm().Title("Is " + a.ExeName() + " your virus scanner?").
			Description(ScannerWarning + "\n\n" + trust.Describe(rule, nil)).
			Affirmative("Yes, it's my scanner").Negative("No").Value(&ok).WithTheme(theme()).Run()
		if !ok {
			fmt.Println(ui.Dim.Render("Nothing saved."))
			return nil
		}
	}
	if err := addIgnore(rule); err != nil {
		return err
	}
	rep, err := respond.Resume(a.ID)
	printReport(rep)
	if err != nil {
		return err
	}
	alerts.Update(a.ID, func(x *alerts.Alert) { x.Status, x.Note = "resolved", "you said this is your scanner" })
	logAnswer("This is my scanner", a.ID, answerName(a), reportWords(rep, nil)+"; "+remembered(rule))
	return nil
}
