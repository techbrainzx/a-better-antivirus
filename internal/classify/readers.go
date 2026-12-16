package classify

// What a program is for, and what it touched.
//
// Who a program is (its signature, where it's installed) says whether it's
// the genuine program. It doesn't say whether the genuine program has any
// business with the bait it opened: Notepad opening the password list on
// your Desktop is you reading a file; Notepad opening Chrome's saved
// passwords is something running inside Notepad. So a program ABA knows the
// kind of (a text editor, a web browser, a chat app, a backup or antivirus
// tool) is judged by both: each kind has the secrets it has a reason to
// open, and the ones it never has.
//
// The reasoning here is the same on every operating system; which programs
// are which kind, and how ABA makes sure it's the genuine one (by its
// signature and where it's installed, never by its name alone), is in
// readers_<os>.go. A program of no kind ABA knows is judged as before.

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// What kind of secret a bait stands for (Bait.Secret).
const (
	SecretFiles   = "files"   // a document in your folders: a password list, a recovery phrase, 2FA codes
	SecretDev     = "dev"     // a developer's login file in your home folder: ~/.aws, ~/.git-credentials, an SSH key
	SecretBrowser = "browser" // a browser's saved passwords, cookies and profile
	SecretChat    = "chat"    // a chat app's login: Discord's token, Telegram's session
	SecretWallet  = "wallet"  // a crypto wallet
	SecretApp     = "app"     // another app's saved logins (FileZilla's servers)
)

// chatBaits are the baits of the catalog's "Apps" that are a chat app's login.
var chatBaits = set("discord", "discord-ptb", "discord-canary", "telegram")

// SecretOf is what kind of secret a catalog bait stands for, by its
// category and ID ("" for a bait of no kind ABA knows: one you added
// yourself may be anything).
func SecretOf(category, id string) string {
	switch category {
	case "Files":
		return SecretFiles
	case "Credentials":
		return SecretDev
	case "Browsers":
		return SecretBrowser
	case "Wallets":
		return SecretWallet
	case "Apps":
		if chatBaits[id] {
			return SecretChat
		}
		return SecretApp
	}
	return ""
}

// secretWords says what a kind of secret is, for a sentence.
func secretWords(secret string) string {
	switch secret {
	case SecretFiles:
		return "your password files"
	case SecretDev:
		return "your developer login files"
	case SecretBrowser:
		return "a browser's saved passwords and cookies"
	case SecretChat:
		return "a chat app's login"
	case SecretWallet:
		return "a crypto wallet"
	case SecretApp:
		return "another app's saved logins"
	}
	return "a bait"
}

// SweepGroup is what a kind of secret counts as when a program reading
// several kinds is weighed (see SweepCounts): your own files, documents and
// developer logins alike, are one (people open and back those up together);
// each app's kind of data is its own.
func SweepGroup(secret string) string {
	if secret == SecretDev {
		return SecretFiles
	}
	return secret
}

// What a program is for.
type readerKind int

const (
	readerNone    readerKind = iota // none ABA knows: judged as before
	readerEditor                    // a text or document editor
	readerBrowser                   // a web browser
	readerChat                      // a chat app
	readerSync                      // a cloud drive that keeps your folders in sync (OneDrive, Dropbox)
	readerBackup                    // a backup or antivirus tool: reading everything is its job
)

// reader is the genuine program of a kind (see readerOf in readers_<os>.go).
type reader struct {
	kind readerKind
	name string // what people call it: "Notepad", "Chrome"
}

// readerSpec is one program of a kind, as each operating system lists them.
type readerSpec struct {
	kind readerKind
	name string
	// exes are its program's names: Windows' file names (lower case), the
	// app's name on macOS (TextEdit for TextEdit.app, which covers its
	// helpers inside it), the program's name on Linux.
	exes []string
	// signer is a part of its signer's name (Windows, macOS; "" on macOS
	// for Apple's own). Linux has no signatures: the package that owns the
	// file vouches for it, in a folder only root can write to.
	signer string
	// dirs are the folders (lower case parts of a path) it installs to for
	// one person, where that's the usual way (Windows): Program Files and
	// the Windows folder always count, being where only an administrator
	// can put it.
	dirs []string
}

// What a kind of program has to do with a kind of secret.
type stance int

const (
	asBefore  stance = iota // nothing to add: judged as before
	itsJob                  // what it's for: a note
	plausible               // something it does for a good reason now and then: a note
	odd                     // possible, but you should hear about it: a warning
	never                   // it has no reason to: a loud warning
)

// stanceOf says what kind k of program has to do with a secret.
func stanceOf(k readerKind, secret string) stance {
	switch k {
	case readerEditor:
		switch secret {
		case SecretFiles:
			return itsJob
		case SecretBrowser, SecretChat, SecretWallet:
			return never
		}
	case readerBrowser:
		switch secret {
		case SecretFiles:
			// Browsers open the files you pick (to upload, to view), and
			// Edge reads what's on your Desktop about a minute after it
			// starts, its shortcuts and the password list among them
			// (issue #35).
			return plausible
		case SecretBrowser:
			// Importing your passwords and bookmarks from another browser,
			// the first time it runs.
			return plausible
		case SecretChat, SecretWallet:
			return never
		}
	case readerChat:
		// Its own data is the real app's, judged before this (Bait.OwnerExes).
		switch secret {
		case SecretFiles, SecretDev, SecretApp:
			return odd // a file you attached, maybe
		case SecretBrowser, SecretChat, SecretWallet:
			return never
		}
	case readerSync:
		// Your folders are what it syncs. Apps' data isn't (it never syncs
		// AppData or ~/Library): that's judged as before, and it counts
		// in a sweep, so a cloud drive's program with stealer code in it
		// (sideloading OneDrive is a known trick) is still caught.
		switch secret {
		case SecretFiles, SecretDev:
			return itsJob
		}
	case readerBackup:
		if secret != "" {
			return itsJob
		}
	}
	return asBefore
}

// excused reports whether a read of secret by kind k is no part of a sweep
// (see SweepCounts): what the program is for, or does for a good reason.
func excused(k readerKind, secret string) bool {
	s := stanceOf(k, secret)
	return s == itsJob || s == plausible
}

// SweepCounts reports whether this program reading a bait of kind secret
// counts when ABA weighs whether it's going through several kinds of
// secrets (the engine's sweep of kinds): every kind does, but what the
// program is for and does for a good reason (a text editor and your
// password list, a browser and another browser's data). A secret of no
// kind ABA knows never does. sig may be nil (not checked yet): then
// nothing is excused.
func (c *Classifier) SweepCounts(image string, pid uint32, sig *provenance.Result, secret string) bool {
	if secret == "" {
		return false
	}
	return !excused(c.readerOf(image, pid, sig).kind, secret)
}

// ReaderName is what people call the program, when ABA knows its kind and
// it's the genuine one ("Notepad"); else its file's name.
func (c *Classifier) ReaderName(image string, pid uint32, sig *provenance.Result) string {
	if r := c.readerOf(image, pid, sig); r.kind != readerNone {
		return r.name
	}
	return filepath.Base(image)
}

// How sure ABA is that you opened a bait yourself (see openedByYou).
const (
	notYou    = iota
	likelyYou // started by the system's app launcher, the file not on its command line (macOS)
	surelyYou // the file on its command line, started by the desktop's file manager
)

// byReader turns verdict v, the one for who the program is, into one for
// what it touched too, when ABA knows what the program is for (see the top
// of this file), or when you opened the bait yourself. A verdict that's
// already critical, a rule's, the real app's at its own decoy, a browser
// going through a fake profile, a trick or a coding agent at work stays
// as it is.
func (c *Classifier) byReader(v Verdict, image string, pid uint32, bait Bait, sig *provenance.Result) Verdict {
	if bait.Secret == "" || sig == nil || v.Tier == config.TierCritical || v.Ignored || v.DecoyOwner || v.Host ||
		v.Evasion || v.NoStop || v.Agent != "" || len(v.Swept) > 0 {
		return v
	}
	exe := strings.ToLower(filepath.Base(image))
	if contains(bait.OwnerExes, exe) && bait.OwnerSigner != "" && sig.Valid &&
		provenance.SignedBy(sig.Signer, bait.OwnerSigner) {
		return v // the real app and its own data: judged before this
	}
	r := c.readerOf(image, pid, sig)
	st := stanceOf(r.kind, bait.Secret)
	who := r.name
	if who == "" {
		who = filepath.Base(image)
	}
	file := filepath.Base(bait.Path)
	if bait.Path == "" {
		file = "the bait"
	}
	how, you := c.openedByYou(image, pid, bait, r)
	if you == likelyYou && st != itsJob {
		you = notYou // (a guess only goes as far as what the program is for)
	}
	with := func(tier config.Tier, why string) Verdict {
		out := v
		out.Tier = tier
		out.Reader = r.name
		out.ReaderKeeps = r.kind == readerSync || r.kind == readerBackup
		out.Reasons = append([]string{why}, v.Reasons...)
		return out
	}
	switch {
	case you != notYou && (st == odd || st == never):
		// The desktop opened it in this program for you, but it's not a
		// file this program has any reason to: said, not kept quiet.
		out := with(config.TierWarn, "it looks like you opened "+file+" yourself, in "+who+" ("+how+"): if you did, that's fine, it's one of ABA's fakes. But "+
			who+" has no reason to open "+secretWords(bait.Secret)+", so if you didn't, something made it open the file")
		out.Unusual = st == never
		return out
	case you != notYou && (st == itsJob || st == plausible || bait.Secret == SecretFiles || v.Tier == config.TierInfo):
		lead := "You opened " + file + " in " + who + " yourself (" + how + ")"
		if you == likelyYou {
			lead = who + " opened " + file + " (" + how + "): most likely you opened it yourself"
		}
		out := with(config.TierInfo, lead+". That's fine: "+fakeWords(bait.Secret))
		out.Yours = true
		return out
	case you != notYou:
		out := v
		out.Reasons = append(append([]string(nil), v.Reasons...), "it looks like you opened "+file+" yourself ("+how+")")
		return out
	}
	switch st {
	case itsJob:
		return with(config.TierInfo, jobWords(r))
	case plausible:
		if bait.Secret == SecretBrowser {
			return with(config.TierInfo, who+" is a web browser reading another browser's data: browsers do that to bring over your passwords and bookmarks, the first time they run")
		}
		return with(config.TierInfo, who+" is a web browser: browsers open the files you pick (to upload or view them) and look through your Desktop now and then (Edge reads what's there a minute after it starts)")
	case odd:
		tier := v.Tier
		if tier.Rank() < config.TierWarn.Rank() {
			tier = config.TierWarn
		}
		return with(tier, who+" is a chat app, and it only has reason to read its own data: fine if you sent or attached "+file+" yourself, otherwise something inside "+who+" is reading your files")
	case never:
		out := with(config.TierWarn, who+" opened "+secretWords(bait.Secret)+". "+who+" has no reason to: this is often malware running inside a normal program")
		out.Unusual = true
		return out
	}
	return v
}

// jobWords says why reading a bait is a reader's job.
func jobWords(r reader) string {
	switch r.kind {
	case readerEditor:
		return r.name + " is a text editor: opening your text files is what it's for"
	case readerSync:
		return r.name + " keeps your folders in sync with the cloud: reading your files is its job"
	case readerBackup:
		return r.name + " is a backup or antivirus tool: reading everything is its job"
	}
	return r.name + " is doing its job"
}

// fakeWords says what the bait you opened is, for the note.
func fakeWords(secret string) string {
	switch secret {
	case SecretFiles, SecretDev:
		return "it's a fake file ABA keeps as a trap, and nothing in it is real"
	}
	return "it's one of ABA's fakes, and nothing in it is real"
}

// containsExact reports whether xs has x, exactly (case and all).
func containsExact(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
