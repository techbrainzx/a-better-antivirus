package trust

import (
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "This is my scanner".
//
// A virus scanner ABA doesn't know (rules_*.go names the ones it does)
// reads every file in a full scan, baits among them, and is caught like a
// stealer going through everything. ABA can't tell the two apart by the
// reads alone: a scan and a stealer's sweep both open everything and send
// nothing yet. So the answer is offered only where nothing else points at
// a stealer, and it is only as safe as your knowing that you installed
// this scanner and started this scan: the app and the command say so.
//
// It is offered for a catch that is a sweep (several apps' data, by one
// program), made of reads only, and none of: anything sent to a place
// stealers send to or a server only ABA's decoys name, your real data, a
// start by a program nobody vouches for (or a faked start), someone
// connected remotely, a trick to dodge detection, administrator rights
// gained around the prompt, code running inside a browser, a script host,
// a copy tool (a backup has its own answer), the system's own tools (on
// Linux: anything in its program folders /usr/bin, /bin, /usr/sbin,
// /sbin, whose ordinary file tools print what they read), a program on
// your blocklist, from a folder you marked untrusted, known malware, a
// container or sandbox.
//
// Only for a program whose maker ABA can check: macOS, its Apple-issued
// developer team; Windows, its exact verified publisher; Linux, the
// package that owns it. Never for one in a folder you can write to, nor
// one with no maker (an unsigned program: its libraries are as writable
// as it is, so its fingerprint vouches for nothing).
//
// What it remembers is the program, never its name (config.IgnoreRule.
// Scanner): that exact path and that maker, checked again on every run.

// The terminal's "What now" offers `aba trust --scanner`
// whenever the app offers "This is my scanner" (one rule for both).
func init() { alerts.ScannerOffered = ScannerOffer }

// ScannerOffer reports whether "This is my scanner" is offered for a
// (see above). It may still need the program's fingerprint
// (ScannerRule's later).
func ScannerOffer(a *alerts.Alert) bool {
	return scannerWhyNot(a) == ""
}

// ScannerRule is the rule "This is my scanner" on a saves, or why it
// can't be said (later is always false now: there is no fingerprint form
// to wait for).
func ScannerRule(a *alerts.Alert) (rule config.IgnoreRule, why string, later bool) {
	if why := scannerWhyNot(a); why != "" {
		return config.IgnoreRule{}, why, false
	}
	p := a.Process
	rule = config.IgnoreRule{AccountID: a.Baits[0].AccountID, Path: p.Image, Scanner: true,
		Note: "your scanner, said " + time.Now().Format("2006-01-02") + " from alert " + a.ID}
	rule.Signer = scannerMaker(p.Signature) // (scannerWhyNot: there is one)
	return rule, "", false
}

// scannerMaker is who a scanner's rule names as its maker: the Apple team
// on macOS, the exact verified publisher on Windows, the package on Linux
// (provenance's Valid there: a package owns it and only root can have
// changed it). "" when there's none to name.
func scannerMaker(sig provenance.Result) string {
	if !sig.Valid || strings.TrimSpace(sig.Signer) == "" {
		return ""
	}
	if runtime.GOOS == "darwin" {
		return classify.TeamOf(sig.Signer) // (Apple's own programs have none: they are the system's)
	}
	return strings.TrimSpace(sig.Signer)
}

// scannerWhyNot is why a's catch isn't one "This is my scanner" is
// offered for ("" when it is).
func scannerWhyNot(a *alerts.Alert) string {
	if a == nil || a.Process == nil || a.Process.Image == "" {
		return "ABA doesn't know which program it was"
	}
	p, v := a.Process, a.Verdict
	exe := filepath.Base(p.Image)
	if len(v.Swept) == 0 {
		// A scan typed at a terminal is held by the day's allowance at
		// its second secret, before its reads add up to a sweep: that
		// hold, of secrets of two apps or kinds, is a scan's catch too
		// (heldScanWhyNot).
		if v.Budget == nil {
			return "it didn't go through many apps' files, as a scan does"
		}
		if why := heldScanWhyNot(v.Budget, exe); why != "" {
			return why
		}
	}
	account := ""
	for i, h := range a.Baits {
		if h.Access != "" && h.Access != "read" {
			return exe + " did more than read"
		}
		if i == 0 {
			account = h.AccountID
		}
		if h.AccountID != account || account != "" && !config.ValidAccountID(account) {
			return "this catch covers more than one account"
		}
	}
	if len(a.Baits) == 0 {
		return "it read no bait"
	}
	switch {
	case len(p.SentTo) > 0 || v.Strike != nil || v.Honey != nil:
		return exe + " sent something out while it read"
	case v.RealData != nil:
		return exe + " read your real data"
	case v.Starter != nil || v.ExitedStarter != nil || v.UnseenStarter != nil || v.FakedParent != "" || v.StartedBy != "":
		return "something ABA doesn't vouch for started " + exe
	case v.Remote != nil:
		return "someone was connected remotely"
	case v.Evasion || v.Privilege != "":
		return exe + " used a trick to dodge detection"
	case v.Host || v.Agent != "" || v.Typed || v.Copied != nil || v.TypedTwice != nil:
		return exe + " isn't a scanner on its own"
	case v.Blocked || v.HighAlert || v.Dispute != nil || v.Untrusted != nil || v.Known != "":
		return "ABA already holds " + exe + " against you"
	case v.Container != "" || v.Flatpak != nil:
		return exe + " runs in a container or sandbox"
	case p.TooBig || p.Signature.Unchecked == provenance.UncheckedBig:
		return exe + " is too big for ABA to check before it runs"
	}
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	// (The system's own folder holds no other maker's scanner on Windows or
	// macOS. On Linux the program folders are refused below, whatever owns
	// them: packaged ClamAV there is known already, an indexer.)
	if classify.ScriptHost(exe) || classify.CopyTool(exe) || classify.CopyScript(p.Image, p.CommandLine) != "" || cls.SystemBinary(p.Image) && runtime.GOOS != "linux" {
		return exe + " isn't a scanner on its own"
	}
	if classify.PinPath(p.Image) != p.Image {
		return exe + " runs in a container or sandbox"
	}
	if classify.ScannerToolFolder(p.Image) {
		return exe + " is one of the system's own tools"
	}
	if scannerMaker(p.Signature) == "" || cls.UserWritable(p.Image) {
		return "ABA can't check who made " + exe + " (no developer signature it can check, or in a folder you can write to)"
	}
	return ""
}

// heldScanWhyNot is why a hold by the day's allowance (b) isn't one "This
// is my scanner" is offered for ("" when it is): it held the reader at
// its second secret of a day (two apps' or kinds' data: the allowance's
// units), with nothing else against it before the hold (b.Plain, which
// the engine sets from the verdict it held), and the reader only reads:
// a tool that sends, packs or copies what it reads, or runs a script, is
// never a scanner on its own. Everything else is asked of it as of a
// sweep (scannerWhyNot).
func heldScanWhyNot(b *classify.BudgetMark, exe string) string {
	units := map[string]bool{}
	for _, u := range b.Units {
		units[u] = true
	}
	switch {
	case len(units) < 2:
		return "it didn't go through many apps' files, as a scan does"
	case b.Tool == "sends" || b.Tool == "packs" || b.Tool == "copies":
		return exe + " sent or carried off what it read"
	case b.Tool == "runs" || b.Ask != "":
		return exe + " isn't a scanner on its own"
	case b.Clear || !b.Plain:
		return "ABA saw more than a scan's reads from " + exe
	}
	return ""
}

// describeScanner is Describe for a scanner's rule.
func describeScanner(r config.IgnoreRule) string {
	who := "no maker ABA can check: not used"
	if r.Signer != "" {
		who = vouchedBy + r.Signer
		if strings.HasPrefix(r.Signer, "(") {
			who = "signed by the developer team " + strings.Trim(r.Signer, "()")
		}
	}
	return "your scanner: its reads of the baits while it only scans, when you or something ABA vouches for started it (changing or deleting a bait, a connection to the internet that ABA sees, or other code loaded into it, seen at its next bait read, ends that for the run, and what it read is judged then); " + r.Path + ", " + who
}
