package engine

// Whom an owner's read belongs to (round 5, re-check 4). What an owner's
// own words say can be arranged by whoever starts it: a word list of
// "printing" commands was beaten eight ways, and the store's helpers
// (gpg-agent, git's credential helpers) never carry the words at all. What
// can't be arranged as easily is what started it. So an owner's read of its
// own store is credited to its starters:
//
//   - quiet when everything above it, up to a typed session (the shell a
//     person typed the command into, by the classifier's strict test, or a
//     coding agent's own process) or an installed app (a third party's
//     signed program in a folder only an administrator writes, not a
//     terminal), is something ABA vouches for (vouchedLink);
//   - judged as that program's own read when a program nothing vouches for
//     is in that chain: the first one above the owner (its first look a
//     warning, then held: the same budget as if it had opened the file
//     itself); a helper the store's tool started for whoever asked it
//     (gpg-agent, a credential helper) is credited the same way, through
//     the chain ABA can see (an agent started long before by something
//     else is that something's: see the limits in the rule's doc);
//   - judged as any reader when neither (a scheduled job, a terminal
//     nobody typed in: tmux new -d, a hidden console): the careful default.

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// ownerCredit is ownerStarter's answer.
type ownerCredit struct {
	quiet bool               // all vouched for, up to a typed session or a coding agent
	line  budgetLine         // when quiet: the lineage of that session (what record owners count under)
	by    *procinfo.Ancestor // a program nothing vouches for above the owner: the read is its own
	// ask: something the person set up (a command typed in a terminal, a
	// scheduled job, an installed app): counted under it, asked about at
	// its limit (starterask.go).
	ask *starterAsk
	// unknown: what started it can't be known (its parent went away and
	// ABA's record didn't see its start): counted with every such read of
	// this account together, as one stranger (round 6, re-check 5).
	unknown bool
	how     string // in words, for the log
}

// ownerStarter says whom the owner pid's read is credited to (v its
// verdict; ct its start time; user the reading account).
func (e *Engine) ownerStarter(cls *classify.Classifier, v classify.Verdict, pid uint32, ct int64, image string, sig provenance.Result, user string) ownerCredit {
	if gpgAgents[strings.ToLower(baseName(image))] {
		if cr, ok := e.agentCredit(cls, image, user); ok {
			return cr
		}
	}
	return e.chainCredit(cls, v, pid, ct, image, sig, user)
}

// chainCredit is ownerStarter for any program pid on its own chain.
func (e *Engine) chainCredit(cls *classify.Classifier, v classify.Verdict, pid uint32, ct int64, image string, sig provenance.Result, user string) ownerCredit {
	var chain []procinfo.Ancestor
	switch {
	case ct != 0 && e.Ops.CreateTime(pid) != ct:
		chain = e.exitedAncestors(pid, ct)
	case cls != nil && cls.Ancestors != nil:
		chain = cls.Ancestors(pid)
	default:
		chain = e.ancestors(pid)
	}
	chain, _ = e.uncut(pid, ct, chain)
	// (A link only the start reports name is never trusted: the walk stops
	// below it. Candidate 4's starter rule, step 11; combine-e.)
	chain, _ = reportSure(chain)
	if len(chain) == 0 && pid != 0 {
		// (Its parent gone, and no record of what started it.)
		return ownerCredit{unknown: true, how: "started by something ABA couldn't see (its parent went away)"}
	}
	homes := e.homes()
	var unvouched *procinfo.Ancestor // the first program nothing vouches for above the owner (not from where stealers come)
	byIt := func(a procinfo.Ancestor) ownerCredit {
		return ownerCredit{by: &a, how: "started by " + baseName(a.Image) + ", which nothing vouches for"}
	}
	for i := range chain {
		a := chain[i]
		if v.Session.PID != 0 && a.PID == v.Session.PID && (v.Session.CreateTime == 0 || a.CreateTime == 0 || a.CreateTime == v.Session.CreateTime) && unvouched == nil {
			// (A typed session: the person's shell, or a coding agent's own
			// process; the lineage is the terminals' or the agent's.)
			return ownerCredit{quiet: true, line: e.lineageOf(cls, v, pid, ct, image, sig, user), how: "started from " + baseName(a.Image)}
		}
		if i == 0 && runtime.GOOS == "windows" && e.typedWindow(cls, a) {
			// (Windows: a batch file typed in cmd, or a script typed in
			// PowerShell, runs inside the window itself, so what it starts
			// is the window's child, as what is typed by hand is. Asked as
			// what was typed in that window: counted under it, one question
			// at its limit, let go once (nothing names the file to allow
			// for good, as with bash -c on the other systems). Windows run
			// 2026-12-15, line 3.)
			if e.installStep(cls, pid) != "" {
				break
			}
			if ask := e.commandAsk(cls, a, user); ask != nil {
				// (That window only, never its program's file: an
				// allowance on cmd.exe would be one for every window.)
				once := strings.ToLower(a.Image) + "\x00" + progOnce + pidCT(a)
				ask.prog, ask.name, ask.where = once, baseName(a.Image), ""
				ask.line = budgetLine{key: "command:" + user + "|" + strings.ToLower(a.Image) + "|" + progTag(once), who: ask.name}
				return ownerCredit{ask: ask, how: "started from what was typed in " + baseName(a.Image)}
			}
			break
		}
		if i > 0 && e.typedWindow(cls, a) {
			// (A shell a person types into: what was typed into it, the
			// link below, is what the person vouched for by typing it:
			// a script, a runner, a program of theirs. Round 6, re-check 5.)
			if unvouched != nil && unvouched.PID != chain[i-1].PID {
				// (A program nothing vouches for below what was typed, not
				// the typed thing itself (one a cloned project ships, one a
				// planted hook starts): its read is its own, as with no
				// typed command above it. Re-check 6, B1.)
				return byIt(*unvouched)
			}
			if e.installStep(cls, pid) != "" {
				break // (a package's install step: no question earns it quiet: the careful default)
			}
			if ask := e.commandAsk(cls, e.typedScript(chain[:i]), user); ask != nil {
				return ownerCredit{ask: ask, how: "started by " + ask.name + ", typed in " + baseName(a.Image)}
			}
			return byIt(chain[i-1])
		}
		if a.Image == "" {
			break
		}
		if !e.vouchedLink(cls, a, homes) {
			if e.fromDrop(cls, a.Image) || unvouched != nil {
				if unvouched != nil {
					return byIt(*unvouched)
				}
				return byIt(a)
			}
			unvouched = &chain[i] // (a typed command above it may still be what it is part of)
			continue
		}
		if s := e.ancestorSig(a); e.appAnchor(cls, a.Image, s, homes) { // (what it runs, by candidate 4's maker check)
			if unvouched != nil {
				return byIt(*unvouched) // (an unsigned helper inside an app: its own read)
			}
			if cls.UserWritable(a.Image) {
				// (An app installed just for you: a folder of yours, so
				// anything running as you can put a signed program there.
				// What started it is still looked at, and it is asked
				// about at its first kind. Re-check 6, B2.)
				if st := e.strangerAbove(cls, v, chain[i+1:], homes); st != nil {
					return byIt(*st)
				}
				ask := e.userAppAsk(a, s, user, homes)
				return ownerCredit{ask: ask, how: "started from " + ask.name + ", installed just for you"}
			}
			ask := e.appAsk(cls, a, s, user)
			return ownerCredit{ask: ask, how: "started from " + ask.name}
		}
		if r := e.jobRunner(cls, a); r != "" && !(reparenter(a) && a.Unconfirmed) {
			if i == 0 {
				// (The scheduler ran the key tool itself: the job is it.)
				if ask := e.jobAsk(cls, procinfo.Ancestor{PID: pid, Image: image, CreateTime: ct}, r, user); ask != nil {
					return ownerCredit{ask: ask, how: "a job " + r + " started: " + ask.name}
				}
				break
			}
			if unvouched != nil {
				return byIt(*unvouched)
			}
			if desktopShell(chain[i-1].Image) {
				// (The person's desktop, whoever started it: what they
				// start from it is theirs, never the scheduler's job. Explorer
				// restarted by a task, then from Task Manager, made typed
				// commands "your scheduled job explorer.exe": Windows run,
				// re-check 4h, line 23.)
				break
			}
			if ask := e.jobAsk(cls, chain[i-1], r, user); ask != nil {
				return ownerCredit{ask: ask, how: "a job " + r + " started: " + ask.name}
			}
			if e.fromDrop(cls, chain[i-1].Image) {
				return byIt(chain[i-1])
			}
			break // (a job whose entry ABA can't read: the careful default)
		}
		if reparenter(a) && a.Unconfirmed && unvouched == nil {
			// (Its parent went away, and ABA's record didn't see what
			// started it: not nobody's. Every such read of this account is
			// one stranger's.)
			return ownerCredit{unknown: true, how: "started by something ABA couldn't see (its parent went away)"}
		}
	}
	if unvouched != nil {
		return byIt(*unvouched)
	}
	return ownerCredit{how: "started by nothing ABA vouches for (no typed terminal, agent, scheduled job or installed app above it)"}
}

// strangerAbove is the first program above a per-user app (above: its
// chain, nearest first) that nothing vouches for or that comes from where
// stealers come, up to a typed session or terminal (the person started
// it); nil when none.
func (e *Engine) strangerAbove(cls *classify.Classifier, v classify.Verdict, above []procinfo.Ancestor, homes []string) *procinfo.Ancestor {
	for j := range above {
		a := above[j]
		if a.Image == "" || (v.Session.PID != 0 && a.PID == v.Session.PID) || e.typedWindow(cls, a) {
			return nil
		}
		if !e.vouchedLink(cls, a, homes) || e.fromDrop(cls, a.Image) {
			return &above[j]
		}
	}
	return nil
}

// typedScript is what a question about a typed command is about, given
// below (the chain from the owner up to the command typed, nearest
// first): the command itself when it is a script, a runner or make; when
// it is a plain program running a script file between it and the owner (a
// git hook under git commit), that script, by its content (an allowance on
// the program would be one for every script it ever runs).
func (e *Engine) typedScript(below []procinfo.Ancestor) procinfo.Ancestor {
	cmd := below[len(below)-1]
	if classify.Runtime(cmd.Image) || isRunner(cmd.Image) {
		return cmd
	}
	for j := len(below) - 2; j >= 0; j-- {
		a := below[j]
		if !classify.Runtime(a.Image) {
			continue
		}
		if id := e.identity(a); id.script != "" {
			return a
		}
	}
	return cmd
}

// isRunner reports whether image is make or a package runner (whose
// question is about the project file and the entry: identity).
func isRunner(image string) bool {
	switch strings.TrimSuffix(strings.ToLower(baseName(image)), ".exe") {
	case "make", "gmake", "mingw32-make", "npm", "yarn", "pnpm", "bun":
		return true
	}
	return false
}

// typedWindow reports whether a is a shell a person types into (the
// classifier's strict test: classify.TypedWindow). A variable for the
// tests, whose fake processes the classifier can't look at.
var typedWindow = func(e *Engine, cls *classify.Classifier, a procinfo.Ancestor) bool {
	if cls == nil || a.PID == 0 || (a.CreateTime != 0 && e.Ops.CreateTime(a.PID) != a.CreateTime) {
		return false
	}
	_, ok := cls.TypedWindow(a.PID, a.Image)
	return ok
}

func (e *Engine) typedWindow(cls *classify.Classifier, a procinfo.Ancestor) bool {
	return typedWindow(e, cls, a)
}

// gpgAgents are GnuPG's helpers that run in the background and open the
// secret keys for whoever asks them over their socket (round 6, re-check
// 5: gpg-agent is never under what asked it).
var gpgAgents = map[string]bool{"gpg-agent": true, "gpg-agent.exe": true, "scdaemon": true, "scdaemon.exe": true, "keyboxd": true, "keyboxd.exe": true}

// gpgClients are the programs that ask gpg-agent for a key: found running
// next to the agent (the same install).
var gpgClients = []string{"gpg", "gpg2", "gpgsm", "gpg-connect-agent", "gpgconf"}

// agentCredit is whom gpg-agent's read is credited to: whoever is asking
// it now. The genuine agent (an owner, by place or record) reading its store
// with no client of the same install running is quiet; with clients
// running, the read is theirs: one started by a stranger makes it that
// stranger's, one started by something the person set up counts there.
func (e *Engine) agentCredit(cls *classify.Classifier, image, user string) (ownerCredit, bool) {
	dir := filepath.Dir(image)
	exe := ""
	if strings.HasSuffix(strings.ToLower(image), ".exe") {
		exe = ".exe"
	}
	var first *ownerCredit
	for _, n := range gpgClients {
		c := filepath.Join(dir, n+exe)
		for _, p := range e.Ops.RunningImage(c) {
			ct := e.Ops.CreateTime(p)
			s := e.verifyLive(p, ct, c)
			cr := e.chainCredit(cls, cls.Final(c, p, classify.Bait{}, s), p, ct, c, s, user)
			switch {
			case cr.by != nil:
				cr.how = "asked by " + n + ", " + cr.how
				return cr, true
			case first == nil || (first.quiet && !cr.quiet):
				x := cr
				x.how = "asked by " + n + ", " + cr.how
				first = &x
			}
		}
	}
	if first != nil {
		return *first, true
	}
	// (The genuine agent, an owner like any (by place or by your package
	// manager's record), opening its own store with nobody of GnuPG's
	// asking: it keeps its keys loaded, and what it hands out needs your
	// passphrase: docs/typed-and-budget.md.)
	return ownerCredit{quiet: true, line: budgetLine{key: "system:" + user, who: "GnuPG's agent"}, how: "GnuPG's own agent, with no program of GnuPG's asking it now"}, true
}

// vouchedLink reports whether a program between an owner and its session
// is one ABA vouches for: the system's own, one where only an
// administrator puts programs, one a package manager of yours installed
// (by its record), node from a node version manager in your home, or a
// signed one. (A script is its interpreter's to run: a script the person
// typed is theirs; one a job started has no session above it.)
func (e *Engine) vouchedLink(cls *classify.Classifier, a procinfo.Ancestor, homes []string) bool {
	image := a.Image
	if cls != nil && cls.SystemBinary(image) {
		return true
	}
	sig := e.ancestorSig(a) // (what it runs, by candidate 4's maker check; its file once it has exited)
	if sig.Valid || vouchedPlace(cls, image, sig) || pkgOwned(image, homes) != "" {
		return true
	}
	return underNodeManager(realPath(image), homes)
}

// appAnchor reports whether image is an installed app whose own lineage
// the owners it starts are counted under (VS Code's git, GitHub Desktop):
// a third party's signed program in a folder only an administrator
// writes, or in the folders apps install into just for you, signed by
// its maker (round 6: VS Code's and GitHub Desktop's per-user installers on
// Windows, JetBrains Toolbox, ~/Applications). Never a terminal (a command
// in a terminal is the person's typed command), the system's own programs
// (a scheduled job, Explorer, launchd) or a script host.
func (e *Engine) appAnchor(cls *classify.Classifier, image string, sig provenance.Result, homes []string) bool {
	n := copyName(image)
	if terminalHosts[n] || classify.ScriptHost(baseName(image)) || cls == nil || cls.SystemBinary(image) || !sig.Valid {
		return false
	}
	if classify.OSVendorSigned(sig) && (runtime.GOOS != "windows" || cls.UserWritable(image) && !perUserApp(image, sig, homes)) {
		return false // (the system's maker: its own programs, never an app's lineage)
	}
	if !cls.UserWritable(image) {
		return true
	}
	return perUserApp(image, sig, homes) && !e.fromDrop(cls, image)
}

// perUserApps are the folders apps install into just for one person, by
// system (under a home folder).
var perUserApps = map[string][]string{
	"darwin":  {"Applications/", "Library/Application Support/JetBrains/Toolbox/apps/"},
	"windows": {`AppData\Local\Programs\`, `AppData\Local\JetBrains\Toolbox\apps\`, `AppData\Local\GitHubDesktop\`},
}

// perUserApp reports whether image is an app installed just for you,
// whose maker's signature ABA verifies: on Windows a publisher's valid
// signature, on macOS an Apple-issued Developer ID (a team in the
// signer's name; never ad hoc). Linux has none ABA can verify (no
// signatures on programs; a Flatpak or Toolbox install in your home has
// only records you can write): there the question is the way.
func perUserApp(image string, sig provenance.Result, homes []string) bool {
	if !sig.Valid || sig.Signer == "" {
		return false
	}
	if runtime.GOOS == "darwin" && !(strings.Contains(sig.Signer, "(") && strings.HasSuffix(sig.Signer, ")")) {
		return false
	}
	for _, h := range homes {
		for _, d := range perUserApps[runtime.GOOS] {
			if paths.Under(image, filepath.Join(h, filepath.FromSlash(d))) {
				return true
			}
		}
	}
	return false
}

// ownerBurst reports whether a quiet read of unit u by an owner, counted
// under line (its typed session's or agent's), is a third developer key
// kind within realSpreadWindow: then it is judged (re-check 4: quiet never
// means uncounted; re-check 5: within the window, not "all today in one
// burst", which a morning's read undid). It notes the read in line's book
// either way.
func (e *Engine) ownerBurst(line, prog string, u budgetUnit) bool {
	_, before, allowed := e.budget.note(line, prog, u)
	if allowed || !devUnit(u.key) {
		return false
	}
	return kindsWithin(before, u, realSpreadWindow) >= budgetDevKinds
}
