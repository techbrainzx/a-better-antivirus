package classify

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "This is my scanner" (config.IgnoreRule.Scanner).
//
// A virus scanner reads every file, baits among them. One ABA knows is let
// through by its maker's signature (rules_*.go); one it doesn't know, the
// person can name once from a catch. That rule covers only bait reads, and
// only while the engine says the read is part of a scan that is still a
// scan (ScannerPass: no write, delete or send by that run, nothing
// steering it). Every other use of rules (sweeps of writes, tricks, traps,
// timed trust) never sees it: ruleCovers refuses it.
//
// The program is the one you named when:
//   - its path is the one it had then, exactly, outside any folder you can
//     write to (and on Linux outside the system's own tool folders, whose
//     ordinary file tools print what they read);
//   - it is signed by the same maker, checked now (macOS: the Apple team;
//     Windows: the exact verified publisher; Linux: the package that owns
//     the file, which only root can have changed). A program with no maker
//     ABA can check is never covered (no fingerprint form);
//   - on every run, what started it is vouched for, as for the offer: the
//     classifier's own verdict for the run without this rule names no
//     starter nobody vouches for, gone, unseen or faked (scannerChainOK);
//     nothing that started it is on your blocklist, in a folder you marked
//     untrusted, or known malware;
//   - no code was slipped into the run: no loader setting in its
//     environment (loaderEnv), and no library loaded from a folder you can
//     write to (Linux: one nobody vouches for), as for a backup's start
//     (scannerCodeWhy).

// ScannerLog, when set, is told why your scanner's run wasn't covered (the
// service log: "why was my scanner caught?").
var ScannerLog func(format string, args ...any)

// HasScannerRule reports whether any of your rules is a scanner's.
func (c *Classifier) HasScannerRule() bool {
	for _, r := range c.Ignore {
		if r.Scanner {
			return true
		}
	}
	return false
}

// scannerCovers is ruleCovers for a scanner's rule (see above), for a
// read of bait (Bait{}: any). sig nil: not checked yet: not covered yet.
func (c *Classifier) scannerCovers(r config.IgnoreRule, image string, pid uint32, bait Bait, sig *provenance.Result) bool {
	// (The exact path, never a pattern: a saved path with * or ? in it is
	// still only itself.)
	if !r.Scanner || !c.ScannerPass || r.Path == "" || image == "" || !paths.Same(r.Path, image) {
		return false
	}
	if r.Signer == "" || sig == nil || !sig.Valid || !ScannerSigner(sig.Signer, r.Signer) || c.UserWritable(image) || ScannerToolFolder(image) {
		return false
	}
	if !c.scannerStartOK(pid) {
		return false
	}
	if why := c.scannerCodeWhy(pid, image, r.Signer); why != "" {
		if ScannerLog != nil {
			ScannerLog("pid %d is your scanner %s, but not covered: %s", pid, image, why)
		}
		if c.ScannerCodeRefused != nil {
			c.ScannerCodeRefused(why)
		}
		return false
	}
	if why := c.scannerChainWhy(image, pid, bait, sig); why != "" {
		if ScannerLog != nil {
			ScannerLog("pid %d is your scanner %s, but not covered: %s", pid, image, why)
		}
		return false
	}
	base := r
	base.Scanner, base.Signer = false, "" // (the signer was matched exactly above)
	return c.ruleCovers(base, image, pid, "", true)
}

// scannerChainWhy says why the run's start isn't vouched for ("" when it
// is): the classifier's own verdict for it, with no scanner's pass, names
// a starter nobody vouches for (running, gone or unseen), a faked parent,
// or a program that started it under a rule of yours: what the offer
// refuses (trust.ScannerOffer). On every run, not only the first.
//
// The starter rule is asked itself too (byLauncher): a verdict for a
// program ABA knows can be settled before what started it is looked at
// (Windows: a signed program in Program Files is "looks legitimate" by
// its place alone). On Windows, a starter ABA can't see isn't vouched for.
func (c *Classifier) scannerChainWhy(image string, pid uint32, bait Bait, sig *provenance.Result) string {
	const why = "something ABA doesn't vouch for started it"
	cc := *c
	cc.ScannerPass = false
	v := cc.decide(image, pid, bait, sig)
	switch {
	case v.Starter != nil, v.ExitedStarter != nil, v.UnseenStarter != nil, v.FakedParent != "", v.StartedBy != "":
		return why
	}
	if l, ok := cc.byLauncher(filepath.Base(image), pid, bait, ""); ok && l.Tier == config.TierCritical {
		return why
	}
	if runtime.GOOS == "windows" {
		if c.Ancestors == nil {
			return "ABA can't see what started it"
		}
		if as := c.Ancestors(pid); len(as) == 0 || as[0].Image == "" || !strings.Contains(as[0].Image, `\`) {
			return "ABA can't see what started it"
		}
	}
	return ""
}

// scannerCodeWhy says why the run may be running code its maker didn't
// ship ("" when nothing says so): a loader setting in its environment, or
// a library loaded from a folder you can write to. Not able to look:
// not vouched for either.
func (c *Classifier) scannerCodeWhy(pid uint32, image, maker string) string {
	if c.Environ == nil {
		return "ABA can't see its environment"
	}
	env := c.Environ(pid)
	if env == nil && runtime.GOOS != "windows" {
		return "ABA can't see its environment"
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		for _, l := range loaderEnv {
			if strings.EqualFold(k, l) && v != "" {
				return "its environment sets " + l + ", which loads other code into it"
			}
		}
	}
	return c.scannerLibraryWhy(pid, image, maker)
}

// codeFilesWhy is scannerLibraryWhy where the system lists a process's
// code files (Windows): the first one in a folder you can write to.
func (c *Classifier) codeFilesWhy(pid uint32) string {
	if c.CodeFiles == nil {
		return "ABA can't see the code it runs"
	}
	files, err := c.CodeFiles(pid)
	if err != nil || len(files) == 0 {
		return "ABA can't see the code it runs"
	}
	for _, f := range files {
		if c.UserWritable(f) {
			return "it runs code from " + f + ", in a folder anything running as you can write to"
		}
	}
	return ""
}

// ScannerSigner reports whether signer is the one a scanner's rule names:
// an Apple team "(TEAMID)" (provenance.SignedBy's team form), else the
// whole verified publisher or package, exactly (case aside). Never a part
// of a name.
func ScannerSigner(signer, want string) bool {
	if signer == "" || want == "" {
		return false
	}
	if teamForm(want) {
		return provenance.SignedBy(signer, want)
	}
	return strings.EqualFold(strings.TrimSpace(signer), strings.TrimSpace(want))
}

// teamForm: "(TEAMID)", ten capital letters or digits in brackets.
func teamForm(s string) bool {
	if len(s) != 12 || s[0] != '(' || s[11] != ')' {
		return false
	}
	for _, ch := range s[1:11] {
		if !(ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9') {
			return false
		}
	}
	return true
}

// TeamOf is the Apple team ID at the end of a macOS signer ("Legal Name
// (TEAMID)": "(TEAMID)"), "" when there is none.
func TeamOf(signer string) string {
	s := strings.TrimSpace(signer)
	if len(s) < 13 || s[len(s)-13] != ' ' {
		return ""
	}
	if t := s[len(s)-12:]; teamForm(t) {
		return t
	}
	return ""
}

// scannerStartOK: nothing that started pid is something ABA blames (on
// your blocklist, from a folder you marked untrusted, known malware).
// Not known who started it: not a scan ABA can vouch for.
func (c *Classifier) scannerStartOK(pid uint32) bool {
	if c.Ancestors == nil {
		return false
	}
	for i, a := range c.Ancestors(pid) {
		if i >= 16 {
			break
		}
		if a.Image == "" {
			continue
		}
		if _, blocked := c.Blocked(a.Image, a.PID, nil); blocked {
			return false
		}
		if c.UntrustedOf(a.Image, a.PID) != nil {
			return false
		}
		if c.Known != nil {
			if _, bad := c.Known(a.Image); bad {
				return false
			}
		}
	}
	return true
}

// ScannerDoubt: something in v besides its reads points at a stealer, or
// at a program that isn't a scanner on its own: everything "This is my
// scanner" refuses in a verdict (trust/scanner.go, scannerWhyNot, which
// says which). The engine asks it of the verdict a read was held from by
// the day's allowance (engine/scanneroffer.go): the hold keeps only some
// of those marks, and none may be lost on the way to the offer.
func (v Verdict) ScannerDoubt() bool {
	return v.Strike != nil || v.Honey != nil || v.RealData != nil ||
		v.Starter != nil || v.ExitedStarter != nil || v.UnseenStarter != nil || v.FakedParent != "" || v.StartedBy != "" ||
		v.Remote != nil || v.Evasion || v.Privilege != "" ||
		v.Host || v.Agent != "" || v.Typed || v.Copied != nil || v.TypedTwice != nil ||
		v.Blocked || v.HighAlert || v.Dispute != nil || v.Untrusted != nil || v.Known != "" ||
		v.Container != "" || v.Flatpak != nil
}
