package classify

// Installed software that nobody vouches for.
//
// A program in Program Files (on a Mac: where only an administrator can put
// things; on Linux: a folder only root can write to, but no package owns
// it) used to get the gentle "installed software" treatment for where it
// is alone: a warning, never frozen. Malware without administrator rights
// can't put itself there, so that was a fair guess. But a stealer that
// asks for administrator rights (the victim clicks yes) can, and does: the
// owner's Discord sample of 2026-12-10 copied itself to
// "C:\Program Files (x86)\Mozilla Maintenance Service\explorer.exe", read
// every bait and every real store within a second, and was only warned
// about. Dropped into AppData in another run, it was frozen in 95 ms.
//
// So where a program is no longer vouches for it by itself. An unsigned
// program there keeps the gentle treatment only when there's a reason to
// believe it was installed normally (see judgeInstall):
//
//   - it has been there for days (installAge), or
//   - an installer ABA can see put it there: one that registered the
//     product with the system (Windows' list of installed programs, which
//     Windows Installer always writes), a signed installer that started it,
//     or an update inside its own product's folder, which has been there
//     for days.
//
// And it loses it, whatever its age, when:
//
//   - it is named like one of the system's own programs, outside the
//     folder the system keeps that program in (explorer.exe in a
//     Mozilla folder);
//   - what started it is a program nobody vouches for (the program you
//     started from Downloads, which copied it there a moment before:
//     ABA's record of process starts keeps that chain after it exits);
//   - it sits in another product's folder without that product's
//     signature (an unsigned file in Edge's, Chrome's or Mozilla's own
//     folder, newer than what the product put there).
//
// Such a program is judged as an unsigned program in your own folders is:
// critical, frozen at its first bait. The fingerprint lookup ABA already
// does after a catch is a fourth reason (see Classifier.Known): known
// malware is never let go once it has opened a bait.

import (
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// siblingMax caps how many of a folder's other files are looked at.
const siblingMax = 12

// installAge is how long an unsigned program must have been where it is to
// count as installed long ago. Days, not minutes: a stealer does its work in
// the minutes after it arrives, and one that waits for a restart (a
// scheduled task, a service) runs within hours. Software people use was
// installed long before.
const installAge = 7 * 24 * time.Hour

// settledBy is how much older the rest of a folder must be than a new
// program in it for that program to count as having arrived later (not
// installed with the rest).
const settledBy = 24 * time.Hour

// InstallMark says why a program in a place for installed software wasn't
// trusted for being there (see judgeInstall). The app and notifications
// say it in the person's language.
type InstallMark struct {
	// Why: "posed" (named like a system program outside its folder),
	// "started" (started by a program nobody vouches for), "foreign"
	// (in another product's folder without its signature), "new" (arrived
	// lately and nothing shows it was installed).
	Why string `json:"why"`
	// Folder is the folder it sits in.
	Folder string `json:"folder"`
	// Posed: the system program's name it carries ("explorer.exe").
	Posed string `json:"posed,omitempty"`
	// By: the program that started it ("Discord_file.exe"), ByWhere where
	// that one is ("downloads", "desktop", "temp", "appdata", or a
	// folder's path), ByExited when it had exited by then.
	By       string `json:"by,omitempty"`
	ByWhere  string `json:"byWhere,omitempty"`
	ByExited bool   `json:"byExited,omitempty"`
	// Owner: whose folder it is, as the signature of what's there says
	// ("Mozilla Corporation").
	Owner string `json:"owner,omitempty"`
	// Age: how long it had been there when it was judged (0: not known).
	Age time.Duration `json:"age,omitempty"`
}

// installFacts is what's known about an unsigned program where installed
// software goes, gathered per system (installed_<os>.go).
type installFacts struct {
	Folder string
	// Posed: the system program's name it carries outside that program's
	// folder ("" if it doesn't).
	Posed string
	// Starter: the first program up its chain (past the system's consoles
	// and shells) that nobody vouches for ("" if none); StarterWhere where
	// it is, StarterExited whether it had exited.
	Starter       string
	StarterWhere  string
	StarterExited bool
	// Owner: the folder is another product's (all that was there before is
	// signed by Owner, and none of it is this program's product).
	Owner string
	// Born: when the program arrived (zero: not known, which counts as
	// just now: a file whose arrival can't be read, or that is gone, is
	// never "installed long ago" for that).
	Born time.Time
	// Ageless: this classifier has no reader of arrival times at all (one
	// made without, as for a quick look outside the engine): age isn't
	// judged. Never set for a file whose time couldn't be read.
	Ageless bool
	// Vouched: why it counts as installed normally even though it's new
	// ("" if nothing says so): registered by an installer, started by a
	// signed installer, an update in its own product's old folder, or run
	// from a terminal someone types into.
	Vouched string
}

// judgeInstall says whether an unsigned program where installed software
// goes has lost the gentle treatment, and why (see the top of this file).
// now is the time it's judged at.
func judgeInstall(f installFacts, now time.Time) (*InstallMark, string, bool) {
	m := &InstallMark{Folder: f.Folder}
	if !f.Born.IsZero() && now.After(f.Born) {
		m.Age = now.Sub(f.Born)
	}
	switch {
	case f.Posed != "":
		m.Why, m.Posed = "posed", f.Posed
		return m, "it's named like " + f.Posed + ", a program of the system's own, but it isn't in the folder the system keeps that program in (" + f.Folder + "): a disguise stealers use", true
	case f.Starter != "":
		m.Why, m.By, m.ByWhere, m.ByExited = "started", f.Starter, f.StarterWhere, f.StarterExited
		by := f.Starter
		if f.StarterExited {
			by += " (which has exited since)"
		}
		return m, "it sits where installed software goes (" + f.Folder + "), but it was started by " + by + ", a program nobody vouches for in " + whereWords(f.StarterWhere) + ": a stealer that got administrator rights copies itself there", true
	case f.Owner != "":
		m.Why, m.Owner = "foreign", f.Owner
		return m, "it sits in another product's folder (" + f.Folder + ", where everything else is signed by " + f.Owner + ") without that signature, and arrived after the rest" + ageWords(m.Age), true
	}
	if f.Ageless || !f.Born.IsZero() && m.Age >= installAge || f.Vouched != "" {
		return nil, "", false
	}
	m.Why = "new"
	when := ageWords(m.Age)
	if f.Born.IsZero() {
		when = " (when, ABA can't tell)"
	}
	return m, "it arrived where installed software goes (" + f.Folder + ")" + when + ", and nothing shows an installer put it there", true
}

// ageWords says how long ago a program arrived (" 5 minutes ago"), "" when
// that isn't known.
func ageWords(d time.Duration) string {
	switch {
	case d <= 0:
		return ""
	case d < 2*time.Minute:
		return " a moment ago"
	case d < 2*time.Hour:
		return " " + strconv.Itoa(int(d/time.Minute)) + " minutes ago"
	case d < 48*time.Hour:
		return " " + strconv.Itoa(int(d/time.Hour)) + " hours ago"
	}
	return " " + strconv.Itoa(int(d/(24*time.Hour))) + " days ago"
}

// whereWords names a kind of folder (see InstallMark.ByWhere) for a
// sentence.
func whereWords(w string) string {
	switch w {
	case "downloads":
		return "your Downloads folder"
	case "desktop":
		return "your Desktop"
	case "temp":
		return "your Temp folder"
	case "appdata":
		return "your AppData folder"
	case "":
		return "a folder you can write to"
	}
	return w
}

// installedVerdict is the verdict for an unsigned program in a place for
// installed software that lost the gentle treatment (critical), with the
// sentence why first.
func installedVerdict(m *InstallMark, why, sigNote string) Verdict {
	return Verdict{Tier: config.TierCritical, Installed: m, Reasons: []string{why, sigNote}}
}

// kindOfWhere names the kind of user folder path is in (see
// InstallMark.ByWhere), "" for none of the named ones. sep is the
// system's path separator.
func kindOfWhere(path string, sep byte) string {
	p := strings.ToLower(path)
	s := string(sep)
	switch {
	case strings.Contains(p, s+"downloads"+s):
		return "downloads"
	case strings.Contains(p, s+"desktop"+s):
		return "desktop"
	case strings.Contains(p, s+"appdata"+s+"local"+s+"temp"+s), strings.Contains(p, s+"windows"+s+"temp"+s),
		strings.HasPrefix(p, "/tmp/"), strings.HasPrefix(p, "/private/tmp/"), strings.HasPrefix(p, "/var/tmp/"), strings.HasPrefix(p, "/private/var/folders/"):
		return "temp"
	case strings.Contains(p, s+"appdata"+s):
		return "appdata"
	}
	return ""
}

// siblingFact is one of the other programs or libraries in a program's
// folder: when it arrived, the product its version information names
// (Windows), and for a program, its signature.
type siblingFact struct {
	Name    string
	Born    time.Time
	Product string
	Exe     bool
	Valid   bool
	Signer  string
}

// settleFolder says whose folder a program that arrived at arrived (of
// product, "" if it names none) is in, going by what was there well before
// it (settledBy). owner: everything that was there is signed by owner and
// none of it is the program's product: it sits in another product's folder.
// own: the folder held the program's own product before (the same product
// name; or neither it nor some of what was there names one, as with an
// unsigned product that writes no version information): an update. Never
// in a folder whose programs are all signed by one maker: there the
// signature says whose it is, not the name the program gives itself.
// newcomer: neither, though the folder had programs before it: it came
// later and isn't the product's (an installer that registered the folder
// long ago doesn't vouch for it). None of them when nothing was there
// before it. When the program arrived isn't known, it counts as having
// arrived just now.
func settleFolder(arrived time.Time, product string, sibs []siblingFact) (owner string, own, newcomer bool) {
	if arrived.IsZero() {
		arrived = timeNow()
	}
	signer, allSigned, exes, before, nameless := "", true, 0, 0, false
	for _, s := range sibs {
		if s.Born.IsZero() || arrived.Sub(s.Born) < settledBy {
			continue // (came with it, or after: says nothing about the folder)
		}
		before++
		switch {
		case product != "" && strings.EqualFold(s.Product, product):
			own = true
		case s.Product == "":
			nameless = true
		}
		if !s.Exe {
			continue
		}
		exes++
		switch {
		case !s.Valid:
			allSigned = false
		case signer == "":
			signer = s.Signer
		case !strings.EqualFold(signer, s.Signer):
			allSigned = false
		}
	}
	// A folder whose programs are all signed by one maker is that maker's:
	// a newcomer without the signature isn't its update, whatever product
	// its own version information names (a string it writes itself: a
	// stealer given administrator rights copies "Mozilla Firefox" too).
	if exes > 0 && allSigned && signer != "" {
		return signer, false, false
	}
	if own {
		return "", true, false
	}
	own = before > 0 && product == "" && nameless
	return "", own, before > 0 && !own
}
