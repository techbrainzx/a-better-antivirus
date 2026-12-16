package classify

// The fake password window (macOS).
//
// A Mac stealer can't read your keychain, your browsers' saved passwords or
// root's files without your login password, and no bait can stand in for
// that. So the stealer asks you for it. Atomic (AMOS), Poseidon, Odyssey,
// Banshee, Cthulhu, MacSync and their relatives show a window that looks like
// the system's own, through osascript (AppleScript):
//
//	display dialog "…enter your password…" default answer "" with hidden answer
//
// often titled "System Preferences" or "Application Helper", with the lock
// icon, and in a loop until `dscl . -authonly <you> <password>` accepts what
// was typed. Then they unlock your keychain with it (`security
// unlock-keychain -p`), take your browsers' keys from it (`security
// find-generic-password -wa Chrome`), or use it with `sudo -S`.
//
// The system's real password windows don't come from osascript: they're
// SecurityAgent's (Authorization Services: System Settings, installers,
// `do shell script … with administrator privileges`), and sudo asks in the
// terminal. A window with a hidden answer from osascript is something that
// wants to look like them. What decides whether it's fake is who's behind it,
// so the chain of processes that led to it is judged here (as byOrigin
// judges a bait's reader), with three answers:
//
//   - PromptCatch: something nobody vouches for is behind it (a program with
//     no valid signature that isn't root's, commands piped into a shell, a
//     script in a place downloads land: Downloads, a disk image, /tmp), or a
//     shell handed its code on the command line from a terminal (the
//     ClickFix way: `/bin/bash -c "$(curl …)"` pasted from a web page)
//     checks a password. The stealer: frozen before you type, if ABA is
//     quick enough, and cut off.
//   - PromptWarn: a window from a command typed in a terminal, from a
//     script of your own, from a coding agent, or from a signed app running
//     from a disk image or Downloads. Fine if it's yours; said, never
//     frozen. If the same chain then checks the password the window got,
//     that's a catch (LinkedWindow).
//   - PromptQuiet: an installed signed app, Apple's own, or a script only an
//     administrator can have put there (Jamf, Kandji, Mosyle and other
//     device-management tools run their password windows that way, as root
//     or as you, from a signed agent). Nothing to say.

import (
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// PromptKind is what a command did with your password.
type PromptKind int

const (
	// PromptWindow: a window asking for a password, what you type hidden.
	PromptWindow PromptKind = iota + 1
	// PromptCheck: a password tried against your account (dscl -authonly,
	// dscl -P, sudo -S).
	PromptCheck
	// PromptKeychain: your keychain unlocked with a password, dumped, or a
	// browser's key read out of it.
	PromptKeychain
)

// PromptCommand is one command that shows a password window or uses a
// password: what it is, in words that never hold the password.
type PromptCommand struct {
	Kind PromptKind
	Tool string // osascript, dscl, security, sudo
	What string
}

// PromptOf says whether a program started with args (image the file it
// runs, cwd its folder) asks for or uses your password (see the top of this
// file). Pure but for reading a script file osascript was handed (readScript).
func PromptOf(image string, args []string, cwd string) (PromptCommand, bool) {
	name := filepath.Base(image)
	if name == "." || name == "/" || name == "" {
		if len(args) == 0 {
			return PromptCommand{}, false
		}
		name = filepath.Base(args[0])
	}
	switch name {
	case "osascript":
		if osaHiddenDialog(args, cwd) {
			return PromptCommand{Kind: PromptWindow, Tool: name, What: "a window asking for a password, with what you type hidden (osascript: display dialog … with hidden answer)"}, true
		}
	case "dscl":
		for i := 1; i < len(args); i++ {
			a := strings.ToLower(args[i])
			switch {
			case (a == "-authonly" || a == "authonly") && i >= 2:
				user := ""
				if i+1 < len(args) {
					user = args[i+1]
				}
				w := "checked whether a password is right with dscl -authonly"
				if user != "" {
					w = "checked whether a password is " + user + "'s with dscl -authonly"
				}
				return PromptCommand{Kind: PromptCheck, Tool: name, What: w}, true
			case args[i] == "-P":
				return PromptCommand{Kind: PromptCheck, Tool: name, What: "logged in to the directory with a password (dscl -P)"}, true
			}
		}
	case "security":
		if w, ok := keychainUse(args); ok {
			return PromptCommand{Kind: PromptKeychain, Tool: name, What: w}, true
		}
	case "sudo":
		for _, a := range args[min(1, len(args)):] {
			if a == "--stdin" || (len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'S')) {
				return PromptCommand{Kind: PromptCheck, Tool: name, What: "handed sudo a password through a pipe (sudo -S)"}, true
			}
			if a == "--" || (a != "" && a[0] != '-') {
				break // the command sudo runs: its own options aren't sudo's
			}
		}
	}
	return PromptCommand{}, false
}

// maxScript is how much of a script file is read to see what it does.
const maxScript = 2 << 20

// readScript reads the start of a script file osascript was handed (nil if
// it can't). Replaced in tests.
var readScript = func(path string) []byte {
	f, err := paths.OpenRegular(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxScript))
	return b
}

// osaHiddenDialog reports whether osascript started with args shows a
// dialog with a hidden answer: in the statements it was given (-e), or in
// the script file it runs (text, or compiled). A script piped into it can't
// be seen; what it does with the password then can (PromptCheck).
func osaHiddenDialog(args []string, cwd string) bool {
	// osascript [-l language] [-i] [-s flags] [-e statement …| programfile] [argument …]
	var stmts []string
	file := ""
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-e" && i+1 < len(args):
			stmts = append(stmts, args[i+1])
			i++
		case a == "-l" || a == "-s":
			i++
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			stmts = append(stmts, a[2:])
		case a == "-" || (len(a) > 1 && a[0] == '-'):
			if len(stmts) > 0 {
				i = len(args) // the script's own arguments from here on
			}
		default:
			if len(stmts) == 0 {
				file = a
			}
			i = len(args) // the rest are the script's arguments
		}
	}
	if len(stmts) > 0 {
		return hiddenDialog([]byte(strings.Join(stmts, "\n")))
	}
	if file == "" || file == "-" {
		return false
	}
	if !filepath.IsAbs(file) {
		if cwd == "" {
			return false
		}
		file = filepath.Join(cwd, file)
	}
	return hiddenDialog(readScript(filepath.Clean(file)))
}

// hiddenDialog reports whether script asks for an answer it hides: in
// AppleScript (display dialog … with hidden answer, or its raw «event
// sysodlog» with «class htxt»), JavaScript for Automation (displayDialog(…,
// {hiddenAnswer: true})), or a compiled script (where the same two are
// kept as the codes "sysodlog" and "htxt").
func hiddenDialog(script []byte) bool {
	if len(script) == 0 {
		return false
	}
	if strings.Contains(string(script), "sysodlog") && strings.Contains(string(script), "htxt") {
		return true
	}
	var b strings.Builder
	for _, r := range strings.ToLower(string(script)) {
		switch r {
		case ' ', '\t', '\n', '\r', '¬': // (¬ continues an AppleScript line)
		default:
			b.WriteRune(r)
		}
	}
	s := b.String()
	return strings.Contains(s, "displaydialog") && strings.Contains(s, "hiddenanswer")
}

// browserKeys are what browsers call their key in your keychain ("Chrome
// Safe Storage", account "Chrome"), which unlocks their saved passwords and
// cookies.
var browserKeys = set("chrome", "chromium", "google chrome", "brave", "brave browser", "microsoft edge", "edge", "opera",
	"opera gx", "vivaldi", "arc", "yandex", "comet", "dia", "thorium")

// keychainUse says what `security` with args does to a keychain that
// stealers do: unlock it with a password, dump it, or read a browser's key.
func keychainUse(args []string) (string, bool) {
	// security [-h] [-i] [-l] [-p prompt] [-q] [-v] command [options]
	cmd, at := "", 0
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "-p" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		cmd, at = a, i
		break
	}
	if cmd == "" {
		return "", false
	}
	rest := args[at+1:]
	switch cmd {
	case "dump-keychain":
		return "dumped a keychain (security dump-keychain)", true
	case "unlock-keychain":
		for _, a := range rest {
			if a == "-p" {
				return "unlocked a keychain with a password given on its command line (security unlock-keychain -p)", true
			}
		}
	case "find-generic-password", "find-internet-password":
		// Value options take the next argument; -g and -w print the secret.
		takes := "acCDGjlsrdkSPt"
		reveal := false
		var names []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if len(a) < 2 || a[0] != '-' {
				continue // a keychain to search
			}
			for k := 1; k < len(a); k++ {
				c := a[k]
				if c == 'g' || c == 'w' {
					reveal = true
					continue
				}
				if strings.IndexByte(takes, c) >= 0 {
					v := a[k+1:]
					if v == "" && i+1 < len(rest) {
						i++
						v = rest[i]
					}
					if c == 's' || c == 'a' || c == 'l' {
						names = append(names, v)
					}
					break
				}
			}
		}
		if !reveal {
			return "", false
		}
		for _, n := range names {
			l := strings.ToLower(strings.TrimSpace(n))
			if browserKeys[l] || browserKeys[strings.TrimSuffix(l, " safe storage")] {
				return "read a browser's key out of your keychain (" + n + "): it unlocks the browser's saved passwords and cookies", true
			}
		}
	}
	return "", false
}

// How sure ABA is that a password window or check is a stealer's.
const (
	PromptQuiet = iota // yours or an installed app's: nothing to say
	PromptWarn         // fine if it's yours: said, never frozen
	PromptCatch        // a stealer's: frozen, cut off
)

// PromptKey is one process of the chain behind a window or a check: two of
// them share one when the same program is behind both.
type PromptKey struct {
	PID     uint32
	Started int64
}

// PromptVerdict is who is behind a password window or check.
type PromptVerdict struct {
	Level   int
	Reasons []string
	Agent   string // the coding agent behind it (never frozen)
	// Chain is the processes behind it that are its own (nearest first,
	// from the window or check itself up to what started it, short of a
	// terminal you type into, an app you installed and launchd). Its
	// processes are frozen with it when it's caught.
	Chain []PromptKey
	// Images are the programs of Chain, in the same order.
	Images []string
	// Root: it runs as root.
	Root bool
}

// promptRoot reports whether pid runs as root. Replaced in tests.
// (Only one known to: one that has exited isn't taken for root's.)
var promptRoot = func(pid uint32) bool {
	u, err := procinfo.UserID(pid)
	return err == nil && u == "0"
}

// downloadPlace: where downloads, disk images and scratch files land (see
// downloaded): a script there is nobody's own.
func downloadPlace(p string) bool {
	return downloaded(p) || strings.HasPrefix(p, "/var/folders/") || strings.HasPrefix(p, "/var/tmp/") ||
		strings.HasPrefix(p, "/private/var/tmp/")
}

// stops reports whether the chain behind a password window ends at l: you
// at a terminal, an app that's installed and signed (Terminal, an editor,
// a device-management agent, one of Apple's apps), or a coding agent.
func stopsAt(l *link) (bool, string) {
	switch {
	case l.kind == kindShell && l.code == codeInput && l.terminal != "":
		return true, "typed"
	case l.kind != kindApp:
		return false, ""
	}
	if _, ok := agentOf(l); ok && AgentsTrusted() {
		return true, "agent"
	}
	if protected[l.name] && l.vouched() {
		return true, "app"
	}
	if l.vouched() && !downloadPlace(l.image) {
		return true, "app"
	}
	return false, ""
}

// JudgePrompt judges who is behind the program at pid (image) that showed
// a password window or used a password (kind): see the top of this file.
func JudgePrompt(pid uint32, image string, kind PromptKind) PromptVerdict {
	links := chain(pid, image)
	if len(links) == 0 {
		return PromptVerdict{Level: PromptWarn, Reasons: []string{"ABA couldn't see which program this was"}}
	}
	v := PromptVerdict{Root: promptRoot(pid)}
	// The chain's own part: up to where it stops.
	end, stop := len(links), ""
	for i := 1; i < len(links); i++ {
		if ok, why := stopsAt(&links[i]); ok {
			end, stop = i, why
			break
		}
	}
	for i := 0; i < end; i++ {
		v.Chain = append(v.Chain, PromptKey{PID: links[i].pid, Started: view.Started(links[i].pid)})
		v.Images = append(v.Images, links[i].image)
	}
	me := &links[0]
	npm := npmAgentRun(links)
	strange, doubt := "", ""
	given := false // a shell or interpreter on the way was handed its code on its command line
	script := false
	for i := 0; i < end && strange == ""; i++ {
		l := &links[i]
		if npm.covers(links, i) {
			continue
		}
		switch {
		case !l.vouched():
			strange = l.image + ", a program with no valid signature (" + vouchNote(l) + "), is behind it"
			if i == 0 {
				strange = l.image + " has no valid signature (" + vouchNote(l) + ")"
			}
		case l.code == codeInput && l.terminal == "" && l.unheld == "":
			strange = l.name + " is running commands piped into it (the \"curl … | sh\" way, or a script fed to osascript): nobody vouches for those"
		case l.code == codeScript && !l.scriptRO && downloadPlace(l.script):
			strange = l.script + " is behind it: a script in " + filepath.Dir(l.script) + ", where downloads and scratch files land"
		case l.code == codeScript && !l.scriptRO:
			script = true
			if doubt == "" {
				doubt = l.script + " is behind it, a script in a folder you can write to"
			}
		case l.code == codeScript:
			// a script the system, a signed app or an administrator put there
		case i > 0 && (l.code == codeGiven || l.code == codeHidden):
			given = true
		case l.kind == kindApp && l.vouched() && downloadPlace(l.image):
			if doubt == "" {
				doubt = l.name + " is signed (" + vouchNote(l) + "), but runs from " + filepath.Dir(l.image) + ", where downloads land"
			}
		}
	}
	// What it does, in the reasons' first words.
	did := map[PromptKind]string{PromptWindow: "a window asking for your password", PromptCheck: "a check of your password",
		PromptKeychain: "a use of your keychain"}[kind]
	switch {
	case strange != "":
		v.Level = PromptCatch
		v.Reasons = []string{strange}
		return v
	case end < len(links) && stop == "agent":
		ag, _ := agentOf(&links[end])
		v.Level, v.Agent = PromptWarn, ag.name
		v.Reasons = []string{"the coding agent " + ag.name + " is behind " + did + " (" + links[end].name + ", " + vouchNote(&links[end]) + ")"}
	case npm != nil:
		v.Level, v.Agent = PromptWarn, npm.name
		v.Reasons = []string{"the coding agent " + npm.name + " is behind " + did + ", run from a terminal"}
	case me.code == codeScript && (me.scriptOK || me.scriptRO):
		v.Level = PromptQuiet // a script that's part of an app, or that only an administrator can have put there
		v.Reasons = []string{me.script + " is behind it: a script only an administrator (or a signed app) can have put there"}
	case end < len(links) && stop == "app" && doubt == "":
		// (A shell line it wrote itself, `sh -c "osascript …"`, is the app's
		// own: device-management agents and signed apps do that.)
		v.Level = PromptQuiet
		v.Reasons = []string{links[end].name + " is behind it (" + vouchNote(&links[end]) + ")"}
	case end < len(links) && stop == "app":
		// An installed app running a script of yours, or a signed app
		// from a disk image.
		v.Level = PromptWarn
		v.Reasons = []string{doubt}
	case end < len(links) && stop == "typed":
		typed := &links[end]
		switch {
		case given && !script:
			// From a terminal, through a shell or an interpreter handed the
			// code on its command line: how a pasted ClickFix command runs.
			// Its window is caught too, before anything is typed into it:
			// an install command you paste doesn't ask for your password in
			// a window it draws itself (sudo asks in the terminal).
			v.Level = PromptCatch
			how := "People don't check their own password this way"
			if kind == PromptWindow {
				how = "Nothing you paste to install a program draws its own window for your password: sudo asks in the terminal, and macOS in its own windows"
			}
			v.Reasons = []string{"it was run by " + givenName(links[:end]) + " from a terminal (" + typed.name + " on " + typed.terminal + "), handed its code on the command line: that's how a command pasted from a web page (\"to fix this, paste this into Terminal\") runs. " + how}
		default:
			v.Level = PromptWarn
			w := "it was started from a terminal (" + typed.name + " on " + typed.terminal + ")"
			if doubt != "" {
				w += ": " + doubt
			}
			v.Reasons = []string{w}
		}
	default:
		// Up to launchd with nothing in its own right on the way.
		admin := v.Root
		for i := 1; i < len(links) && !admin; i++ {
			l := &links[i]
			// Root above it (`launchctl asuser`, `sudo -u` you), or a script
			// only an administrator can have put there. Only a live
			// process counts: one that has exited is known from the record
			// (exitedLink) without a PID, and PID 0 is the kernel's, root.
			admin = (l.pid > 1 && promptRoot(l.pid)) || (l.code == codeScript && l.scriptRO)
		}
		switch {
		case admin && doubt == "":
			v.Level = PromptQuiet
			v.Reasons = []string{"it was started by the system for an administrator (as root, or from a script only an administrator can have put there): an administrator's or a device-management tool's own"}
		case doubt != "" || given:
			v.Level = PromptWarn
			v.Reasons = []string{orStr(doubt, "it was started in the background (by "+links[len(links)-1].name+"), not by an app ABA can vouch for")}
		default:
			v.Level = PromptWarn
			v.Reasons = []string{me.name + " was started in the background (by " + links[len(links)-1].name + ")"}
		}
	}
	return v
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// givenName names the shells and interpreters in links that were handed
// their code on the command line.
func givenName(links []link) string {
	var n []string
	for i := 1; i < len(links); i++ {
		if l := &links[i]; l.code == codeGiven || l.code == codeHidden {
			n = append(n, l.name)
		}
	}
	if len(n) == 0 {
		return links[0].name
	}
	return strings.Join(n, " in ")
}

// ---- a window, then a check from the same chain ----

// windowFor is how long a password window is remembered for the check that
// follows it: a stealer loops until what was typed is right.
const windowFor = 15 * time.Minute

type shownWindow struct {
	at    time.Time
	keys  []PromptKey
	label string
}

var (
	windowsMu sync.Mutex
	windows   []shownWindow
)

// NoteWindow remembers that the chain keys showed a password window
// (label: which program).
func NoteWindow(keys []PromptKey, label string) {
	windowsMu.Lock()
	defer windowsMu.Unlock()
	kept := windows[:0]
	for _, w := range windows {
		if time.Since(w.at) < windowFor {
			kept = append(kept, w)
		}
	}
	windows = append(kept, shownWindow{at: time.Now(), keys: append([]PromptKey(nil), keys...), label: label})
	if len(windows) > 256 {
		windows = windows[len(windows)-256:]
	}
}

// LinkedWindow reports whether a password window was shown lately by one of
// the processes in keys (the chain behind a check): the same program asked
// for the password and now uses it. It returns which window.
func LinkedWindow(keys []PromptKey) (string, bool) {
	windowsMu.Lock()
	defer windowsMu.Unlock()
	for i := len(windows) - 1; i >= 0; i-- {
		w := windows[i]
		if time.Since(w.at) >= windowFor {
			continue
		}
		for _, a := range w.keys {
			for _, b := range keys {
				if a.PID == b.PID && a.Started == b.Started && a.Started != 0 {
					return w.label, true
				}
			}
		}
	}
	return "", false
}
