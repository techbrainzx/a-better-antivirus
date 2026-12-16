package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/doctor"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/streamer"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

var timeNow = time.Now

// ---- alerts ----

func alertsCmd() *cobra.Command {
	var all bool
	c := &cobra.Command{
		Use:   "alerts",
		Short: "What touched your baits",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			limit := 25
			if all {
				limit = 0
			}
			list, err := alerts.List(limit)
			if err != nil {
				return err
			}
			// --all: the touches by programs ABA trusts too (no alert;
			// package trusted), in a short section under the table.
			touches := ""
			if all {
				if l, err := trusted.Load(trusted.File()); err == nil {
					touches = trustedTouchLines(l, time.Now(), ui.Width())
				}
			}
			if len(list) == 0 {
				fmt.Println(ui.Dim.Render("No alerts yet. ") + ui.Hint("Try", "aba test"))
				if touches != "" {
					fmt.Print("\n" + touches)
				}
				return nil
			}
			fmt.Println(ui.AlertTable(list, ui.Width()))
			if touches != "" {
				fmt.Print("\n" + touches)
			}
			fmt.Println("\n" + ui.Hint("Details:", "aba alerts show <id>") + ui.Dim.Render("  (the last part of the ID is enough)"))
			return nil
		},
	}
	c.Flags().BoolVar(&all, "all", false, "show every alert")
	c.AddCommand(&cobra.Command{
		Use:   "show <id>",
		Short: "Everything about one alert",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			setDetails(a) // (--json: the whole alert, as `aba alerts json` prints it)
			fmt.Print(ui.AlertDetail(a))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "json <id>",
		Short: "Raw alert JSON (for scripts)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			setDetails(a)
			b, _ := json.MarshalIndent(a, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	})
	c.AddCommand(alertsDoneCmd())
	return c
}

// ---- release / kill / resume ----

func printReport(rep *respond.Report) {
	for _, l := range rep.Lines {
		fmt.Println(ui.Good.Render(ui.IconOK) + " " + l)
	}
	for _, l := range rep.Errors {
		fmt.Println(ui.Bad.Render(ui.IconBad) + " " + l)
	}
	if len(rep.Lines) == 0 && len(rep.Errors) == 0 {
		fmt.Println(ui.Dim.Render("Nothing to undo: no isolation, frozen processes or blocks are active."))
	}
}

func releaseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "release [alert-id]",
		Short: "Undo everything: reconnect, unfreeze, unblock",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			id := ""
			if len(args) == 1 {
				a, err := alerts.Load(args[0])
				if err != nil {
					return err
				}
				id = a.ID
			}
			rep, err := respond.Release(id)
			printReport(rep)
			return err
		},
	}
}

func killCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "kill <alert-id>",
		Short: "It's malware: end what an alert froze",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			fmt.Println(ui.Dim.Render("Saving the evidence before ending it…"))
			rep, err := respond.Kill(args[0])
			printReport(rep)
			logAnswer("Kill it", args[0], exeOf(args[0]), reportWords(rep, err))
			return err
		},
	}
}

func resumeCmd() *cobra.Command {
	var ignore, always bool
	c := &cobra.Command{
		Use:   "resume <alert-id>",
		Short: "Let it run again, without trusting it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			if always {
				// (The shared gate first, before the answer is saved, as
				// every answer that lets a held program run: combine-e.)
				if err := respond.LetRunGate(a); err != nil {
					return err
				}
				// (Before it's let go: the service reads the record when it
				// hears of the answer.)
				if err := alwaysAllow(a); err != nil {
					return err
				}
				if a.Verdict.Budget.Ask != "" && !a.Did(config.ActionFreeze) {
					// (A scheduled job's question, told but not held:
					// nothing to let go.)
					fmt.Println("Always allowed: ABA asks again only if it changes.")
					return nil
				}
			}
			rep, err := respond.Resume(a.ID)
			printReport(rep)
			logAnswer("Let it run", a.ID, answerName(a), reportWords(rep, err)+"; nothing trusted")
			if err != nil {
				return err
			}
			if a.Process == nil || a.Process.Image == "" {
				return nil
			}
			if ignore || (!yesMode && ui.IsTTY()) {
				a = withFingerprint(a)
			}
			rule, why := trust.Rule(a)
			if why != "" {
				if ignore {
					fmt.Println(ui.Dim.Render("Not adding a rule: " + why + "."))
				}
				return nil
			}
			if !ignore && !yesMode && ui.IsTTY() {
				huh.NewConfirm().Title("Trust " + a.ExeName() + " from now on?").
					Description(rule.Path + "\n" + trust.Describe(rule, baitNames())).
					Affirmative("Yes").Negative("No").Value(&ignore).WithTheme(theme()).Run()
			}
			if ignore {
				logAnswer("Trust it too", a.ID, answerName(a), remembered(rule))
				return addIgnore(rule)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&ignore, "ignore", false, "also add an ignore rule for this program")
	c.Flags().BoolVar(&always, "always", false, "a held read: always allow this program to read the stores the alert names")
	return c
}

// alwaysAllow records "Always allow this program for these stores" for the
// held read a (its Budget mark): that program, by its file, on the stores
// the alert named, from now on (the engine's budget.go).
func alwaysAllow(a *alerts.Alert) error {
	b := a.Verdict.Budget
	if b == nil || b.Lineage == "" || b.Image == "" || len(b.Units) == 0 {
		return fmt.Errorf("alert %s isn't a held read: there's nothing to always allow", alerts.ShortID(a.ID))
	}
	if !b.AlwaysOffered() {
		return fmt.Errorf("alert %s can only be let run once: it wasn't a command you typed", alerts.ShortID(a.ID))
	}
	err := config.UpdateState(func(st *config.State) error {
		st.NoteBudgetAlways(config.BudgetAlways{Lineage: b.Lineage, Image: b.Image, Prog: b.AllowProg(), Read: append([]string(nil), b.Read...),
			Units: append([]string(nil), b.Units...), AlertID: a.ID, At: time.Now()})
		return nil
	})
	if err == nil {
		logAnswer("Always allow this program for these stores", a.ID, answerName(a), b.Image+" on "+strings.Join(b.Read, ", "))
	}
	return err
}

// trustCmd is the one-click "it's mine" from an alert: undo anything done to
// the program and stop alerting on it. The rule is as narrow as possible (see
// package trust): only the baits it read, pinned to its publisher, its exact
// file if unsigned, or its exact command line if it's a script host. Given
// several alerts (the app's History, ticked), each gets the rule it would
// get alone, and the ones that can't be trusted for good are skipped.
func trustCmd() *cobra.Command {
	var once, bulk, scanner bool
	var confirm string
	var periods []string
	c := &cobra.Command{
		Use:     "trust <alert-id> [<alert-id>…]",
		Short:   "It's yours: undo everything, stop alerting about it",
		Example: "  aba trust 7f3a\n  aba trust 7f3a 91bc 0d2e",
		Args:    cobra.RangeArgs(1, maxTrustAtOnce),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if scanner {
				if bulk || once || len(periods) != 0 || len(args) != 1 || cmd.Flags().Changed("confirm") {
					return exitf("--scanner is for one alert, on its own")
				}
				return trustScanner(args[0])
			}
			if bulk || cmd.Flags().Changed("confirm") {
				if !bulk || once || len(periods) != 0 {
					return errBulkReview
				}
				return reviewedBulk(args, confirm)
			}
			period, err := trustPeriod(args, once, periods)
			if err != nil {
				return err
			}
			if period != "" {
				return trustTimed(args[0], period)
			}
			if len(args) > 1 {
				if once {
					return exitf("--once is for one alert: `aba resume <alert-id>` lets each run again without trusting it")
				}
				return trustSeveral(args)
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			return trustOne(a, once)
		},
	}
	c.Flags().BoolVar(&bulk, "bulk", false, "review permanent approvals for exact alert IDs, including one selection")
	c.Flags().StringVar(&confirm, "confirm", "", "save the approvals shown by --bulk with this review digest")
	c.Flags().StringArrayVar(&periods, "for", nil, "trust one open catch for 10m, 1h or until computer restart (restart). All end at restart")
	c.Flags().BoolVar(&once, "once", false, "undo what ABA did this once, and trust nothing")
	c.Flags().BoolVar(&scanner, "scanner", false, "this is my virus scanner: let it read baits during a scan, nothing more")
	return c
}

// loadAlert, saveIgnore and resumeAlert are the steps of an answer (tests
// stand in for them).
var (
	loadAlert   = alerts.Load
	saveIgnore  = addIgnore
	resumeAlert = respond.ResumeNoted
)

// trustOne is "It's mine" on alert a (once: this once, trusting nothing).
// While someone is connected through a remote session it's refused before
// anything is saved (round 6: the rule was saved first, and stayed when
// the resume was refused).
func trustOne(a *alerts.Alert, once bool) error {
	if err := respond.RefuseWhileConnected(a); err != nil {
		return err
	}
	if a.Process == nil || a.Process.Image == "" {
		return exitf("alert %s has no program to trust", a.ID)
	}
	// It was "Not mine" before: trusting never reverses that cleanup
	// on its own (putting a file back, unblocking, turning an entry
	// back on). That is its own reviewed decision.
	if err := checkPriorActions(a); err != nil {
		return err
	}
	// (The popup and the app said "for good" by trust.ForGood, and pass
	// --once when they said "this once": the same answer here.)
	if trust.ForGood(a) {
		a = withFingerprint(a)
	}
	rule, why := trust.Rule(a)
	if once && why == "" {
		why = "you said to let it run this once"
	}
	// What you said is remembered first, then the program runs
	// again: never the other way round (a backup let go before its
	// rule was in force was frozen again at its very next file). The
	// rest of this run is covered either way (respond.Resume).
	if why == "" {
		if err := saveIgnore(rule); err != nil {
			return err
		}
	}
	// (What the alert is to say is saved with the resume, in one write:
	// see respond.ResumeNoted.)
	note, said := "you trusted this program", ""
	if why != "" {
		// Like `aba resume`: what ABA did is undone this once, and
		// nothing is trusted.
		note, said = "you said it was yours (not trusted permanently)", "Unfrozen this once, not trusted permanently: "+why+"."
		switch {
		case a.Verdict.KeepRunning:
			b := alerts.BrowserName(a.ExeName())
			note = "you gave " + b + " its internet back (nothing trusted)"
			said = "Nothing was trusted (" + why + "). " + b + "'s internet is back, the same as `aba resume " + a.ID + "`."
		case a.Verdict.Host:
			note = "let run again by you (nothing trusted)"
			said = "Nothing was trusted (" + why + "). What ABA froze or cut off for this alert runs again, the same as `aba resume " + a.ID + "`."
		}
	}
	rep, err := resumeAlert(a.ID, note)
	printReport(rep)
	if err != nil {
		return err
	}
	if why != "" {
		fmt.Println(ui.Warn.Render(said))
		logAnswer("It's mine", a.ID, answerName(a), reportWords(rep, nil)+"; nothing remembered: "+why)
		return nil
	}
	logAnswer("It's mine", a.ID, answerName(a), reportWords(rep, nil)+"; "+remembered(rule))
	return nil
}

// maxTrustAtOnce is the most alerts `aba trust` takes at once.
const maxTrustAtOnce = 50

// trustSeveral is `aba trust` with several alerts: each one that can be
// trusted for good gets the rule it would get alone (trust.Several), and is
// undone; the others are skipped, with why, and left as they are.
func trustSeveral(ids []string) error {
	var list []*alerts.Alert
	seen := map[string]bool{}
	for _, id := range ids {
		a, err := loadAlert(id)
		if err != nil {
			return err
		}
		if seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		if trust.ForGood(a) {
			a = withFingerprint(a)
		}
		list = append(list, a)
	}
	// Refused while someone is connected, before anything is saved (round 6).
	if err := respond.RefuseWhileConnected(list...); err != nil {
		return err
	}
	rules, trusted, skipped := trust.Several(list)
	// (Remembered first, then let go: see trustCmd.)
	if len(rules) > 0 {
		if err := addIgnore(rules...); err != nil {
			return err
		}
	}
	setDetails(map[string]any{"trusted": nonNilStrings(trusted), "skipped": append([]trust.Skipped{}, skipped...)})
	return finishBulk(rules, trusted, skipped)
}

func finishBulk(rules []config.IgnoreRule, trusted []string, skipped []trust.Skipped) error {
	for _, id := range trusted {
		rep, err := respond.ResumeNoted(id, "you trusted this program")
		if len(rep.Lines) > 0 || len(rep.Errors) > 0 {
			printReport(rep)
		}
		if err != nil {
			return err
		}
		for i, t := range trusted {
			if t == id && i < len(rules) {
				logAnswer("It's mine (several at once)", id, "", reportWords(rep, nil)+"; "+remembered(rules[i]))
			}
		}
	}
	for _, s := range skipped {
		logAnswer("It's mine (several at once)", s.ID, s.Program, "skipped, nothing done: "+s.Why)
	}
	for _, s := range skipped {
		name := s.Program
		if name == "" {
			name = "alert " + alerts.ShortID(s.ID)
		}
		fmt.Println(ui.Warn.Render("Skipped "+name+": "+s.Why+".") + " " + ui.Hint("To let it run this once:", "aba resume "+alerts.ShortID(s.ID)))
	}
	if len(rules) == 0 {
		return exitf("nothing was trusted: none of these can be trusted for good")
	}
	return nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// baitNames maps bait IDs to their display names (best effort).
func baitNames() map[string]string {
	names := map[string]string{}
	if st, err := config.LoadState(); err == nil {
		for id, b := range st.Baits {
			names[id] = b.Name
		}
	}
	return names
}

// addIgnore saves rules. A rule for a program that already has one widens the
// existing rule's baits instead of adding a duplicate.
func addIgnore(rules ...config.IgnoreRule) error {
	cfg, err := mustConfig()
	if err != nil {
		return err
	}
	names := baitNames()
	for _, r := range rules {
		i := mergeApproval(&cfg.Ignore, r)
		fmt.Println(ui.Good.Render(ui.IconOK) + " trusting " + r.Path + ui.Dim.Render(" ("+trust.Describe(cfg.Ignore[i], names)+")"))
	}
	if err := config.SaveConfig(cfg); err != nil {
		return err
	}
	return install.Reload()
}

// ---- test ----

func testCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "test",
		Short: "Watch it catch a harmless fake stealer",
		Long: "Copies ABA to " + platform.TempFolder + " (where stealers run from) and reads a bait with it.\n" +
			"You will see the detection, the freeze and the popup. The test program runs locally.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			return reviewedTest("instant", runTest)
		},
	}
}

// appInstalled: the desktop app is there (the service opens it on a catch,
// where it can run; see service.openAlertWindow).
var appInstalled = func() bool {
	fi, err := os.Stat(paths.InstalledApp())
	return err == nil && fi.Mode().IsRegular() && runtime.GOOS == "windows"
}

func runTest() (err error) {
	if s, _ := svcctl.Status(); s != svcctl.Running {
		return exitf("the service isn't running (%s); try `aba doctor --fix`", s)
	}
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	cfg, err := config.LoadConfig()
	if err != nil {
		return err
	}
	st = st.WatchState(cfg)
	u, _ := people.Current()
	target := testBait(st, u.SID)
	if target == "" {
		return exitf("no active baits to test with")
	}

	version := st.ServiceVersion
	if version == "" {
		return exitf("the running service version is unknown; try again after it starts")
	}
	reserved, finish, err := reserveTest(version, false)
	if err != nil {
		return err
	}
	outcome := config.TestFailed
	defer func() { err = errors.Join(err, finish(outcome)) }()

	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}

	baitName := filepath.Base(target)
	for _, bs := range st.Baits {
		for _, f := range bs.Files {
			if strings.EqualFold(f.Path, target) {
				baitName = bs.Name
			}
		}
	}
	fmt.Println()
	fmt.Println(ui.Banner("safe test"))
	fmt.Println()
	fmt.Println(" " + ui.Plain.Render("A harmless copy of ABA in "+platform.TempFolder+" is about to read ") + ui.Bold.Render(baitName) + ui.Plain.Render(","))
	fmt.Println(" " + ui.Plain.Render(words.testNetwork))
	fmt.Println()
	fmt.Println(" " + ui.Good.Render(ui.IconArr) + ui.Dim.Render(" Running the fake stealer…"))
	step("A harmless fake stealer is about to read " + baitName + ".")

	reader, err := startBaitReader(b, target, "")
	if err != nil {
		return err
	}
	defer reader.Close() // (deletes its file through its handle, never by name)
	tr, err := readerRequest(reader, target)
	if err != nil {
		return err
	}
	tr.Reserved = reserved
	data, err := json.Marshal(tr)
	if err != nil {
		return err
	}
	if err := config.WriteDataFile(paths.TestFile(), data); err != nil {
		return err
	}
	defer os.Remove(paths.TestFile())
	if err := reader.release(); err != nil {
		return err
	}
	step("Waiting for ABA to catch it…")
	start := time.Now()
	var found *alerts.Alert
	for time.Since(start) < 20*time.Second && found == nil {
		time.Sleep(200 * time.Millisecond)
		if state, err := config.LoadState(); err == nil {
			status := state.Verification[version]
			if status.Attempted.Equal(reserved) && status.Outcome == config.TestNotFrozen {
				outcome = config.TestNotFrozen
				return exitf("ABA detected the test reader but couldn't confirm a freeze")
			}
		}
		list, _ := alerts.List(5)
		for _, a := range list {
			if result := tr.Outcome(a); result != config.TestMissed {
				found, outcome = a, result
				break
			}
		}
	}
	died := !procinfo.Alive(tr.PID, tr.Created)
	reader.Close()
	if found == nil {
		outcome = config.TestMissed
		fmt.Println()
		if died {
			fmt.Println(" " + ui.Bad.Bold(true).Render(ui.IconBad) + " " + ui.Plain.Render("The fake stealer ("+reader.As+") stopped without a confirmed freeze."))
			return exitf("test could not run")
		}
		fmt.Println(" " + ui.Bad.Bold(true).Render(ui.IconBad) + " " + ui.Plain.Render("ABA couldn't confirm a freeze within 20 seconds."))
		fmt.Println("   " + ui.Hint("Find out why with", "aba doctor") + ui.Dim.Render(", and the log at "+paths.LogFile()))
		return exitf("test failed")
	}
	fmt.Println()
	if outcome != config.TestPassed {
		return exitf("ABA detected the test reader but couldn't confirm a freeze")
	}
	step("Caught and frozen.")
	details := map[string]any{"alertId": found.ID, "latencyMs": found.LatencyMS, "instant": found.Instant}
	setDetails(details)
	fmt.Print(renderTestResult(found))
	return nil
}

// signedByMicrosoftCmd: `aba signed-by-microsoft <file>` exits 0 only if
// file is code-signed by Microsoft, with a chain to one of Microsoft's own
// roots and not revoked (provenance.VerifyMicrosoft). ABA-Setup.exe runs it
// (with the aba.exe it has just installed) on the WebView2 installer it
// downloads, before it starts that installer as administrator.
func signedByMicrosoftCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "signed-by-microsoft <file>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := provenance.VerifyMicrosoft(args[0]); err != nil {
				return fmt.Errorf("%s isn't signed by Microsoft: %w", args[0], err)
			}
			fmt.Println("signed by Microsoft")
			return nil
		},
	}
}

func testReaderCmd() *cobra.Command {
	var beacon, do, send string
	var registered bool
	var at, stay int64
	c := &cobra.Command{
		Use:    "test-reader <path>...",
		Hidden: true,
		Args:   cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// --beacon: an address to keep in memory, the way a stealer keeps
			// where it sends.
			held := []byte(beacon)
			if registered {
				var ready [1]byte
				if _, err := io.ReadFull(os.Stdin, ready[:]); err != nil || ready[0] != 1 {
					return nil // parent went away before registration
				}
			} else {
				time.Sleep(700 * time.Millisecond)
			}
			if at > 0 {
				// --at: open at that instant (Unix ms), with others started
				// to open theirs then too (the end-to-end test of many
				// stealers at once, issue #149).
				time.Sleep(time.Until(time.UnixMilli(at)))
			}
			for i, p := range args {
				if i > 0 {
					time.Sleep(300 * time.Millisecond)
				}
				if i == 1 && send != "" {
					// --send: what a stealer does with what it read, after
					// the first file and before the next (the bait).
					cl := &http.Client{Timeout: 10 * time.Second}
					if r, err := cl.Post(send, "text/plain", strings.NewReader("aba end-to-end test")); err == nil {
						r.Body.Close()
					}
				}
				switch do {
				case "overwrite":
					// What ransomware does: open it to write, not to read,
					// and write over the start of it.
					if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
						f.Write([]byte("XXXXXXXXXXXXXXXX"))
						f.Close()
					}
				case "delete":
					os.Remove(p)
				default:
					f, err := os.Open(p)
					if err == nil {
						buf := make([]byte, 512)
						f.Read(buf)
						f.Close()
					}
				}
			}
			if stay > 0 {
				// --stay: as long as a stealer takes to send what it read,
				// then gone (frozen before that, it never exits).
				time.Sleep(time.Duration(stay) * time.Millisecond)
				return nil
			}
			time.Sleep(60 * time.Second) // stay alive so the freeze is real; ABA kills us
			runtime.KeepAlive(held)
			return nil
		},
	}
	c.Flags().BoolVar(&registered, "registered", false, "")
	c.Flags().StringVar(&beacon, "beacon", "", "")
	c.Flags().StringVar(&send, "send", "", "")
	c.Flags().Int64Var(&at, "at", 0, "")
	c.Flags().Int64Var(&stay, "stay", 0, "")
	// --do overwrite|delete: act like ransomware or a wiper on the files
	// instead of reading them (for the end-to-end tests).
	c.Flags().StringVar(&do, "do", "", "")
	return c
}

// ---- doctor ----

func doctorCmd() *cobra.Command {
	var fix, monitoring bool
	var repair string
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Check that everything is armed (--fix repairs)",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Checking the baits means knowing where they are: admin only.
			if err := requireAdmin(); err != nil {
				return err
			}
			if repair != "" {
				results, err := doctor.Repair(repair)
				if err != nil {
					return err
				}
				setDetails(doctorDetails(true, nil, results))
				for _, r := range results {
					fmt.Printf("%s · %s\n", r.Name, r.Detail)
				}
				return nil
			}
			if monitoring {
				// A request only. The desktop waits for a newer store check
				// before showing a change in coverage.
				return svcctl.Send(svcctl.CheckNow)
			}
			fixed := []string{}
			if fix {
				for _, d := range doctor.Fix() {
					fixed = append(fixed, d)
					fmt.Println(ui.Good.Render(ui.IconOK) + " " + d)
				}
				svcctl.Send(svcctl.CheckNow)
				fmt.Println()
			}
			fmt.Println(ui.Banner("doctor"))
			fmt.Println()
			fixes := 0
			results := doctor.Run()
			setDetails(doctorDetails(fix, fixed, results))
			for _, r := range results {
				var icon string
				switch r.Level {
				case doctor.OK:
					icon = ui.Good.Render(ui.IconOK)
				case doctor.Note:
					icon = ui.Info.Render("i")
				case doctor.Warning:
					icon = ui.Warn.Render(ui.IconWarn)
				default:
					icon = ui.Bad.Render(ui.IconBad)
				}
				fmt.Printf(" %s %-17s %s\n", icon, r.Name, r.Detail)
				if r.Fix != "" && r.Level >= doctor.Warning {
					fmt.Println("   " + strings.Repeat(" ", 17) + " " + ui.Hint("→", r.Fix))
					fixes++
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&fix, "fix", false, "repair what can be repaired (admin)")
	c.Flags().BoolVar(&monitoring, "check-monitoring", false, "request the service’s regular monitoring check (admin)")
	c.Flags().StringVar(&repair, "repair", "", "repair and recheck one issue from the health check (admin)")
	c.MarkFlagsMutuallyExclusive("fix", "check-monitoring", "repair")
	return c
}

// ---- learn ----

// learnCmd is what's left of `aba learn` (learning mode was removed): one
// line saying where trusting several apps at once went. Hidden; it takes
// its old flags so that scripts calling it don't fail.
func learnCmd() *cobra.Command {
	c := &cobra.Command{
		Use:    "learn",
		Short:  "Removed: trust several apps at once with `aba trust <id> <id>…`",
		Hidden: true,
		Args:   cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("Learning mode was removed. To trust several of your own apps at once: " + ui.Code.Render("aba trust <alert-id> <alert-id>…") + " (IDs from " + ui.Code.Render("aba alerts") + "), or tick them in the app's History and press \"It's mine\".")
			return nil
		},
	}
	c.Flags().Bool("stop", false, "")
	c.Flags().Int("extend", 0, "")
	c.Flags().Int("days", 0, "")
	c.Flags().String("trust", "", "")
	for _, f := range []string{"stop", "extend", "days", "trust"} {
		c.Flags().MarkHidden(f)
	}
	return c
}

// ---- ignore ----

func ignoreCmd() *cobra.Command {
	c := &cobra.Command{Use: "ignore", Short: "Programs you trust to touch baits"}
	c.AddCommand(&cobra.Command{
		Use: "list", Short: "Show ignore rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			names := baitNames()
			details := ruleDetails(cfg.Ignore, names)
			for _, g := range cfg.TimedTrust {
				if g.Active() {
					details = append(details, timedDetail(g, names))
				}
			}
			setDetails(map[string]any{"rules": details})
			if len(details) == 0 {
				fmt.Println(ui.Dim.Render(words.noRules))
				return nil
			}
			for _, d := range details {
				number := ""
				if d.Number > 0 {
					number = strconv.Itoa(d.Number)
				}
				fmt.Printf(" %2s  %s %s %s %s\n", number, d.Rule.Path, ui.Dim.Render("("+d.Says+")"), ui.Fainter.Render(d.Rule.Note), ui.Fainter.Render("["+d.ID+"]"))
			}
			return nil
		},
	})
	var signer, note string
	var tricks bool
	add := &cobra.Command{
		Use: "add <path-pattern>", Short: "Ignore a program (globs: * within a folder, ** across folders)",
		Example: words.ignoreExample,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if why := tricksRuleProblem(args[0], signer, tricks); why != "" {
				return exitf("%s", why)
			}
			return addIgnore(config.IgnoreRule{Path: args[0], Signer: signer, Note: note, Tricks: tricks})
		},
	}
	add.Flags().StringVar(&signer, "signer", "", "also require this code-signing publisher (recommended)")
	add.Flags().StringVar(&note, "note", "", "a note for yourself")
	add.Flags().BoolVar(&tricks, "allow-tricks", false, "also when it reads baits in ways that look like evasion (some backup and security tools do)")
	c.AddCommand(add)
	c.AddCommand(&cobra.Command{
		Use: "remove <number | id>", Short: "Remove an ignore rule (its number or [id] from `ignore list`)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(args[0])
			if err != nil || len(args[0]) == 12 {
				n = 0
				for _, g := range cfg.TimedTrust {
					if g.ID() == strings.ToLower(args[0]) {
						return removeTimed(g)
					}
				}
				for i, r := range cfg.Ignore {
					if r.ID() == strings.ToLower(args[0]) {
						n = i + 1
					}
				}
			}
			if n > len(cfg.Ignore) && n <= len(cfg.Ignore)+len(cfg.TimedTrust) {
				return exitf("remove temporary trust with its [id] from ignore list")
			}
			if n < 1 || n > len(cfg.Ignore) {
				return exitf("no rule %s", args[0])
			}
			r := cfg.Ignore[n-1]
			if err := config.UpdateProtection(func(current *config.Config) error {
				for i, rule := range current.Ignore {
					if rule.ID() == r.ID() && config.ReviewRule(rule) == config.ReviewRule(r) {
						current.Ignore = append(current.Ignore[:i], current.Ignore[i+1:]...)
						return nil
					}
				}
				return exitf("review the current Trusted list again")
			}); err != nil {
				return err
			}
			setDetails(map[string]bool{"saved": true})
			fmt.Println(ui.Good.Render(ui.IconOK) + " removed " + r.Path)
			return install.Reload()
		},
	})
	c.AddCommand(ignoreChangedCmd())
	return c
}

// tricksRuleProblem says why a rule may not allow evasion-like reads ("" if
// it may). Such a rule is the one thing that lets a program read baits unseen,
// so it has to name a program nothing else can pass for: one with a publisher,
// or one in a folder only administrators can write to.
func tricksRuleProblem(pattern, signer string, tricks bool) string {
	if !tricks || signer != "" {
		return ""
	}
	if (&classify.Classifier{Env: classify.DefaultEnv()}).UserWritable(pattern) {
		return words.tricks
	}
	return ""
}

// ---- bait ----

func baitCmd() *cobra.Command {
	c := &cobra.Command{Use: "bait", Short: "See, add or remove baits"}
	c.AddCommand(&cobra.Command{
		Use: "list", Short: "Planted baits and their health",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			st, err := config.LoadState()
			if err != nil {
				return err
			}
			var ids []string
			for id := range st.Baits {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			hidden, hideable := map[string]bool{}, false
			if cfg, err := config.LoadConfig(); err == nil {
				for _, b := range cfg.Baits {
					spec, ok := baits.SpecFor(b)
					hidden[b.ID] = ok && spec.Hide
					hideable = hideable || (ok && spec.Hideable && st.Baits[b.ID] != nil)
				}
			}
			for _, id := range ids {
				bs := st.Baits[id]
				status := ui.Good.Render(bs.Status)
				switch bs.Status {
				case "retired":
					status = ui.Dim.Render("retired")
				case "error", "missing":
					status = ui.Bad.Render(bs.Status)
				}
				name := bs.Name
				if hidden[id] {
					name += ui.Dim.Render(" (hidden)")
				}
				fmt.Printf(" %-20s %-8s %s\n", id, status, name)
				for _, f := range bs.Files {
					if f.Audit {
						fmt.Println("   " + ui.Fainter.Render(f.Path))
					}
				}
			}
			var waiting []string
			for id := range st.Waiting {
				waiting = append(waiting, id)
			}
			sort.Strings(waiting)
			for _, id := range waiting {
				// Not planted: macOS or Windows didn't let ABA make it yet (baits.Wait).
				fmt.Printf(" %-20s %-8s %s\n", id, ui.Warn.Render("waiting"), st.Waiting[id].Name)
				fmt.Println("   " + ui.Fainter.Render("not planted yet: "+platform.OSName()+" doesn't let ABA make it yet. ABA plants it by itself once it may (`aba doctor` says why)"))
			}
			fmt.Println("\n" + ui.Hint("View one without tripping it:", "aba bait show <id>"))
			if hideable {
				fmt.Println(ui.Hint("Hide one from "+platform.FileManager+" (it stays a bait):", "aba bait hide <id>"))
			}
			return nil
		},
	})
	c.AddCommand(baitHideCmd())
	c.AddCommand(&cobra.Command{
		Use: "catalog", Short: words.catalogShort,
		RunE: func(cmd *cobra.Command, args []string) error {
			if svcState, _ := svcctl.Status(); svcState != svcctl.NotInstalled {
				if err := requireAdmin(); err != nil { // which ones are planted is admin-only
					return err
				}
			}
			cfg, err := config.LoadConfig()
			u := config.UserInfo{}
			if err == nil {
				u = cfg.User
			} else if u, err = install.CurrentUser(); err != nil {
				return err
			}
			st, _ := config.LoadState()
			ours := map[string]bool{}
			if st != nil {
				for id := range st.Baits {
					ours[id] = true
				}
			}
			for _, cat := range baits.Categories() {
				fmt.Println(ui.Heading(cat))
				for _, a := range baits.Plan(u, ours) {
					if a.Spec.Category != cat {
						continue
					}
					mark := ui.Good.Render(ui.IconOK)
					extra := ui.Dim.Render(a.Spec.Description)
					if ours[a.Spec.ID] {
						mark = ui.Good.Render("●")
					} else if !a.Available {
						mark, extra = ui.Fainter.Render("–"), ui.Fainter.Render(a.Reason)
					}
					fmt.Printf(" %s %-20s %s\n   %s\n", mark, a.Spec.ID, a.Spec.Name, extra)
				}
			}
			fmt.Println("\n" + ui.Dim.Render("● planted  ✓ available  – not suitable here") + "    " + ui.Hint("Change:", "aba configure"))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "show <id>", Short: "Print a bait's contents without opening (tripping) it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			st, err := config.LoadState()
			if err != nil {
				return err
			}
			bs := st.Baits[args[0]]
			if bs == nil {
				return exitf("no bait %q (see `aba bait list`)", args[0])
			}
			type shown struct {
				Path   string `json:"path"`
				Size   int64  `json:"size"`
				Text   string `json:"text,omitempty"`
				Binary bool   `json:"binary"`
			}
			var files []shown
			for _, f := range bs.Files {
				files = append(files, shown{Path: f.Path, Size: f.Size, Text: strings.ReplaceAll(f.Text, "\r\n", "\n"), Binary: f.Text == ""})
			}
			setDetails(map[string]any{"id": bs.ID, "name": bs.Name, "files": files})
			for _, f := range bs.Files {
				fmt.Println(ui.Heading(f.Path))
				if f.Text != "" {
					fmt.Println(strings.ReplaceAll(f.Text, "\r\n", "\n"))
				} else {
					fmt.Println(ui.Dim.Render(fmt.Sprintf("(binary, %d bytes)", f.Size)))
				}
			}
			return nil
		},
	})
	var asFile bool
	addBait := &cobra.Command{
		Use: "add <path | catalog id>", Short: "Turn any file into a bait, or switch on one from the catalog",
		Long: "With a path: that file becomes a bait (created with fake passwords if it doesn't exist).\n" +
			"With an ID from `aba bait catalog` (e.g. chrome-profile): that bait is planted.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if spec, ok := baits.ByID(args[0]); ok && !asFile {
				// (Done by the service while it runs: install.Upkeep.)
				d, err := install.Upkeep(install.UpkeepCatalog, spec.ID)
				if err != nil {
					return err
				}
				if st, _ := config.LoadState(); st != nil && st.Waiting[spec.ID] != nil {
					fmt.Println(ui.Warn.Render("!") + " chosen: " + spec.Name + ". " + ui.Dim.Render(d))
					return install.Reload()
				}
				fmt.Println(ui.Good.Render(ui.IconOK) + " planted: " + spec.Name + ". " + ui.Dim.Render(d))
				return install.Reload()
			}
			p, _ := filepath.Abs(args[0])
			// In your own user folder, reached without junctions or links, and
			// if it's there already, yours (baits.CustomPath): checked again
			// whenever ABA plants or puts it back.
			p, err = baits.CustomPath(p, cfg.User)
			if err != nil {
				return exitf("%s can't be a bait: %v", args[0], err)
			}
			id := install.CustomID(p)
			for _, b := range cfg.Baits {
				if b.ID == id {
					return exitf("%s is already a bait", p)
				}
			}
			cfg.Baits = append(cfg.Baits, config.BaitConfig{ID: id, Path: p})
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			d, err := install.Upkeep(install.UpkeepSync, "")
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + p + " is now a bait (" + id + "). " + ui.Dim.Render(d))
			setDetails(map[string]any{"id": id, "path": p})
			return install.Reload()
		},
	}
	addBait.Flags().BoolVar(&asFile, "file", false, "the argument is a file's path, even if it looks like a catalog ID")
	c.AddCommand(addBait)
	c.AddCommand(&cobra.Command{
		Use: "rename", Short: words.renameShort,
		Long: "A stealer may know the names ABA can give baits, so every install picks its own from what file\n" +
			"grabbers look for. This picks again: baits whose name changes are removed and planted under the new one.\n" +
			"Baits you added yourself, and fake profiles inside your browsers, stay where they are.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if _, err := mustConfig(); err != nil {
				return err
			}
			d, err := install.Upkeep(install.UpkeepRename, "")
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + d + ". " + ui.Hint("See them:", "aba bait list"))
			return install.Reload()
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "replant <id>", Short: "Plant a bait again with fresh fake content",
		Long: "Takes the bait away and plants it again under the same name, with new fake passwords, keys and tokens (for\n" +
			"the same fake person). Access alone cannot establish what was sent. ABA replaces only its own unchanged\n" +
			"files. It leaves your files and anything rewritten since planting alone.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			if _, err := mustConfig(); err != nil {
				return err
			}
			d, err := install.Upkeep(install.UpkeepReplant, args[0])
			if rerr := install.Reload(); err == nil {
				err = rerr
			}
			if err != nil {
				return err
			}
			setDetails(map[string]any{"id": args[0]})
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + d)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "remove <id>", Short: "Remove a bait", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if config.CatalogBaitID(args[0]) != args[0] {
				return exitf("use aba accounts to change protection for this profile")
			}
			var keep []config.BaitConfig
			for _, b := range cfg.Baits {
				if b.ID != args[0] {
					keep = append(keep, b)
				}
			}
			if len(keep) == len(cfg.Baits) {
				// Not selected any more, but still planted: an earlier removal
				// couldn't delete it (see plantBaits). Syncing tries again.
				st, _ := config.LoadState()
				if st == nil || st.Baits[args[0]] == nil {
					return exitf("no bait %q", args[0])
				}
			}
			var planted []config.BaitFile // the files ABA made for it, to check afterwards
			if st, _ := config.LoadState(); st != nil && st.Baits[args[0]] != nil {
				for _, f := range st.Baits[args[0]].Files {
					if f.Created {
						planted = append(planted, f)
					}
				}
			}
			cfg.Baits = keep
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			_, err = install.Upkeep(install.UpkeepSync, "")
			// The service re-reads the baits either way: anything the sync did
			// change, it has to know about.
			if rerr := install.Reload(); err == nil {
				err = rerr
			}
			if err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " removed " + args[0])
			// ABA only deletes a file it made if it's still exactly as it left it
			// (else a real app may have moved in): say so when one stays.
			for _, f := range planted {
				fi, err := os.Stat(f.Path)
				if err != nil {
					continue
				}
				why := "it's still there"
				if fi.Size() != f.Size || !fi.ModTime().Equal(f.ModTime) {
					why = fmt.Sprintf("it changed after ABA made it, so it may be something else's now (%d bytes, written %s; ABA's was %d bytes, written %s)",
						fi.Size(), fi.ModTime().UTC().Format(time.RFC3339Nano), f.Size, f.ModTime.UTC().Format(time.RFC3339Nano))
				}
				fmt.Println(" " + ui.Warn.Render("!") + " " + ui.Plain.Render("left "+f.Path+" in place: "+why+". Delete it yourself if it's not yours."))
			}
			return nil
		},
	})
	return c
}

// ---- notify (runs in the user's session, started by the service) ----

func notifyCmd() *cobra.Command {
	var demo bool
	c := &cobra.Command{
		Use: "notify <alert-id>", Hidden: true, Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Closed by the service (answered elsewhere, replaced, the
			// service stopping): its dialog goes with it.
			notify.EndChildrenOnSignal()
			if demo {
				// Preview the alert UI with fake data; the buttons do nothing.
				a := demoAlert()
				notify.Show(popupToast(notify.PlanFor(a), notify.Language("")))
				notify.ShowPopup(a, "")
				return nil
			}
			// Started by the service, the alert arrives on standard input (ABA's
			// alert files are for administrators only; this runs as you). Given an
			// ID instead, it's read from the files: that takes admin rights.
			var env notify.Envelope
			if len(args) == 1 {
				a, err := alerts.Load(args[0])
				if err != nil {
					return err
				}
				env.Alert = a
			} else {
				b, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
				if err != nil || json.Unmarshal(b, &env) != nil || (env.Alert == nil && env.Withdraw == "") {
					return exitf("usage: aba notify <alert-id>")
				}
			}
			// The words in the person's language: the one picked in the app
			// (the service passes it on), else their system's.
			lang := notify.Language(env.Lang)
			if env.Withdraw != "" {
				// The alert was answered: its notifications go (withdraw.go).
				notify.Withdraw(env.Withdraw)
				return nil
			}
			a := env.Alert
			// A notification about an alert that waits for an answer carries
			// a tag: the service takes it down once the alert is answered
			// (notify: withdraw.go).
			// One that only tells more about it (it came back) has a tag of
			// its own: it never takes the alert's own notification's place.
			show := func(w notify.Words) {
				w.Tag = notify.AskingTag(a)
				if env.FollowUp {
					w.Tag = notify.FollowUpTag(a)
				}
				notify.Show(w)
			}
			// Streamer mode (the person's own setting, package streamer):
			// the headline, the program's name and a neutral line; the rest
			// in the app. The catch itself is the service's and unchanged.
			if streamer.Now().Active {
				switch {
				case env.ToastOnly && env.Toast != nil:
					show(env.Toast.ForStream().In(lang))
				case env.ToastOnly:
					show(notify.StreamToast().In(lang))
				case !a.Test && a.Tier == config.TierInfo:
					show(notify.PlanFor(a).ForStream().In(lang))
				default:
					show(popupToast(notify.PlanFor(a).ForStream(), lang))
					notify.ShowStreamPopup(a, lang)
					return nil
				}
				time.Sleep(3 * time.Second) // let the toast process start before we exit
				return nil
			}
			if env.ToastOnly {
				// Only a notification: the app shows the rest. (Its buttons
				// open the app on the alert; on Linux, Show waits for them.)
				if env.Toast != nil {
					show(env.Toast.In(lang))
				} else {
					show(notify.Words{Style: notify.StyleWarn, Head: a.Title, Body: a.Summary, Alarm: true})
				}
				time.Sleep(3 * time.Second) // let the toast process start before we exit
				return nil
			}
			// Info is just noted. Everything else gets
			// the popup, so marking an app as yours is one click.
			quiet := !a.Test && a.Tier == config.TierInfo
			if quiet {
				show(notify.PlanFor(a).In(lang))
				time.Sleep(3 * time.Second) // let the toast process start before we exit
				return nil
			}
			show(popupToast(notify.PlanFor(a), lang))
			cli := paths.InstalledCLI()
			if _, err := os.Stat(cli); err != nil {
				cli, _ = os.Executable()
			}
			notify.ShowPopupIn(a, cli, lang)
			return nil
		},
	}
	c.Flags().BoolVar(&demo, "demo", false, "show a sample alert (nothing is installed or changed)")
	return c
}

// popupToast is the notification that comes with a popup: the popup is
// where it's answered, so the notification has no buttons of its own (and
// doesn't wait for them).
func popupToast(p notify.Plan, lang string) notify.Words {
	w := p.In(lang)
	w.Alert, w.Buttons = "", nil
	return w
}

func demoAlert() *alerts.Alert {
	a := &alerts.Alert{
		ID: "DEMO", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierCritical,
		Title:   words.demoTitle,
		Summary: words.demoSummary,
		Baits:   []alerts.BaitHit{{Name: "passwords.txt on the Desktop", Path: words.demoBait, Access: "read", Time: time.Now()}},
		Process: &alerts.Process{PID: 4242, Image: words.demoImage},
	}
	a.AddAction(config.ActionFreeze, nil, "1 process frozen")
	a.AddAction(config.ActionBlockProgram, nil, "")
	return a
}

// ---- instant freeze ----

// ---- preset ----

// presetCmd sets the protection level. Strict requires a current review.
func presetCmd() *cobra.Command {
	var warnActs, critActs, confirm, approve string
	var review bool
	c := &cobra.Command{
		Use:   "preset [alert|balanced|strict|custom]",
		Short: "How ABA responds when something takes a bait",
		Long: "alert, balanced or strict; or custom with your own actions for suspicious (--warn) and critical\n" +
			"(--critical) readers, comma-separated, from: freeze, block-program, kill, isolate, disable-adapters.\n" +
			"Every reader is alerted on either way; an empty list means only that.\n\n" +
			"Switching to strict first lists the apps that touched baits recently and were only warned about\n" +
			"(Strict would freeze them), so you can trust yours; --review shows that list without switching.",
		Example: "  aba preset balanced\n  aba preset strict\n  aba preset --review\n  aba preset custom --warn block-program --critical freeze,block-program,kill",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			switching := len(args) == 1 && strings.EqualFold(args[0], "strict")
			if review || switching {
				if review && len(args) > 0 || cmd.Flags().Changed("warn") || cmd.Flags().Changed("critical") || cmd.Flags().Changed("confirm") && confirm == "" || cmd.Flags().Changed("approve") && approve == "" {
					return errStrictReview
				}
				return strictReview(cfg, switching, confirm, approve)
			}
			if cmd.Flags().Changed("confirm") || cmd.Flags().Changed("approve") {
				return errStrictReview
			}
			if len(args) == 0 {
				fmt.Println("The protection level is " + ui.Bold.Render(cfg.PresetName()) + ".")
				for _, p := range config.Presets {
					fmt.Printf("  %-9s %s\n", p.ID, ui.Dim.Render(p.Description))
				}
				fmt.Println(ui.Hint("Change:", "aba preset alert|balanced|strict"))
				return nil
			}
			id := strings.ToLower(args[0])
			custom := cmd.Flags().Changed("warn") || cmd.Flags().Changed("critical")
			if id == "custom" {
				if !custom {
					return exitf("say what happens: `aba preset custom --warn <actions> --critical <actions>`")
				}
				warn, err := parseActions(warnActs)
				if err != nil {
					return exitf("--warn: %v", err)
				}
				crit, err := parseActions(critActs)
				if err != nil {
					return exitf("--critical: %v", err)
				}
				cfg.Preset = "custom"
				cfg.Responses = map[config.Tier][]config.Action{}
				if len(warn) > 0 {
					cfg.Responses[config.TierWarn] = warn
				}
				if len(crit) > 0 {
					cfg.Responses[config.TierCritical] = crit
				}
			} else if custom {
				return exitf("--warn and --critical go with `aba preset custom`")
			} else if _, ok := config.PresetByID(id); !ok {
				return exitf("use `aba preset alert`, `balanced`, `strict` or `custom`")
			} else {
				if err := cfg.ApplyPreset(id); err != nil {
					return err
				}
			}
			if err := config.UpdateProtection(func(current *config.Config) error {
				current.Preset, current.Responses = cfg.Preset, cfg.Responses
				return nil
			}); err != nil {
				return err
			}
			setDetails(map[string]bool{"saved": true})
			fmt.Println(ui.Good.Render(ui.IconOK) + " Protection level: " + cfg.PresetName() + ui.Dim.Render(" ("+responseLine(cfg)+")"))
			return install.Reload()
		},
	}
	c.Flags().StringVar(&warnActs, "warn", "", "custom: actions for suspicious readers, comma-separated")
	c.Flags().StringVar(&critActs, "critical", "", "custom: actions for critical readers, comma-separated")
	c.Flags().StringVar(&confirm, "confirm", "", "digest from the current Strict review")
	c.Flags().StringVar(&approve, "approve", "", "comma-separated reviewed rule IDs to trust permanently with --confirm")
	c.Flags().BoolVar(&review, "review", false, "list the apps Strict would freeze that were only warned about, and trust yours (without switching)")
	return c
}

func instantCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "instant [on|off]",
		Short: "Freeze readers the moment they open a bait",
		Long:  words.instantLong,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if cfg.InstantFreeze {
					state = ui.Good.Render("on")
				}
				fmt.Println("Instant freeze is " + state + ".  " + ui.Hint("Change:", "aba instant on|off"))
				return nil
			}
			before := cfg.InstantFreeze
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.InstantFreeze = true
			case "off":
				cfg.InstantFreeze = false
			default:
				return exitf("use `aba instant on` or `aba instant off`")
			}
			if err := saveTrapSwitch(cfg, "instant", before != cfg.InstantFreeze); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Instant freeze " + args[0])
			return install.Reload()
		},
	}
	return c
}

// testReason is the verdict of the test alert in a few words.
func testReason(a *alerts.Alert) string {
	r := a.Summary
	if len(a.Verdict.Reasons) > 0 {
		r = a.Verdict.Reasons[0]
	}
	if i := strings.Index(r, " ("); i > 0 {
		if j := strings.Index(r[i:], ")"); j > 0 {
			r = r[:i] + r[i+j+1:]
		}
	}
	return r
}

// renderTestResult is what `aba test` prints once ABA has reacted.
func renderTestResult(found *alerts.Alert) string {
	var b strings.Builder
	rows := [][3]string{{"", "Caught", ui.TierWord(found.Tier) + ui.Dim.Render(": "+testReason(found))}}
	switch {
	case found.Did(config.ActionFreeze) && found.Instant:
		rows = append(rows, [3]string{"", "Frozen", ui.Good.Bold(true).Render(fmt.Sprintf("%d ms", found.LatencyMS)) + ui.Dim.Render(" after it opened the bait, before it could read a byte")})
	case found.Did(config.ActionFreeze):
		rows = append(rows, [3]string{"", "Frozen", ui.Good.Bold(true).Render(fmt.Sprintf("%d ms", found.LatencyMS)) + ui.Dim.Render(" after the read")})
	default:
		rows = append(rows, [3]string{"x", "Not frozen", ui.Dim.Render("see the alert for why")})
	}
	alert := "desktop popup requested"
	if appInstalled() {
		alert = "desktop app requested"
	}
	rows = append(rows, [3]string{"", "Desktop", ui.Dim.Render(alert)})
	for _, r := range rows {
		mark := ui.Good.Bold(true).Render(ui.IconOK)
		switch r[0] {
		case "x":
			mark = ui.Bad.Bold(true).Render(ui.IconBad)
		case "-":
			mark = ui.Dim.Render(ui.IconDot)
		}
		fmt.Fprintf(&b, " %s %s %s\n", mark, ui.Plain.Render(fmt.Sprintf("%-11s", r[1])), r[2])
	}
	b.WriteString("\n " + ui.Plain.Render("This tests one bait. Network blocking isn't tested.") + ui.Dim.Render(" Everything ABA saw: ") + ui.Code.Render("aba alerts show "+found.ID[strings.LastIndex(found.ID, "-")+1:]) + "\n")
	return b.String()
}

func checkPriorActions(a *alerts.Alert) error {
	if a == nil || !a.Dispute.Active() {
		return nil
	}
	var left []string
	for _, st := range a.Dispute.Steps {
		if st.Undoable() {
			left = append(left, st.ID)
		}
	}
	if len(left) == 0 {
		return nil
	}
	return exitf("You said \"Not mine\" on alert %s and ABA cleaned up after it (%s). Trusting it doesn't put any of that back.\n"+
		"Review the changes to alert %s before trusting it again.", alerts.Visible(a.ID), strings.Join(left, ", "), alerts.Visible(a.ID))
}
