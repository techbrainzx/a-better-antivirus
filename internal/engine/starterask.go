package engine

// One fair question for what the person set up themselves (round 6,
// re-check 5).
//
// Round 5 credited an owner's read (git, ssh, aws, docker…) to what started
// it, and was quiet only under a typed session, a coding agent or an
// installed app. Honest work is often none of those: a deploy script you
// typed (./deploy.sh, npm run deploy, make deploy), a job you scheduled
// yourself (cron, launchd, systemd, Task Scheduler), an editor installed
// just for you. They were frozen as "Possible stealer" or warned every day,
// with nothing to answer for good.
//
// Now each of those is a starter the reads are counted under, by what it
// is (starterAsk): quiet below its limit; at the limit, held or told once,
// as one plain question naming it ("A script you started, deploy.sh in
// ~/proj, used three kinds of your keys"), never as a stealer unless
// something else says so, with "Always allow" for exactly that script, job
// or app. The allowance is keyed on what it is now: a script by its
// content, a runner by its project file and the entry it ran, a job by its
// entry and script, an app by its maker. An edited script, project file or
// job entry is asked about again.
//
// It buys no quiet for a stranger: a typed command from where stealers
// come (Downloads, a temporary folder, a downloaded file, a folder you
// marked untrusted) is not credited; a package's install step is not; an
// unsigned program under an app or a job is that program's own read.

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The kinds of starter a question can be about (classify.BudgetMark.Ask).
const (
	askCommand = "command" // a command typed in a terminal: a script, a runner (npm run, make), a program of yours
	askJob     = "job"     // a scheduled job the person set up
	askApp     = "app"     // an installed app, and what runs inside it (plug-ins, extensions)
	askUserApp = "userapp" // an app installed just for you, whose maker ABA verifies (round 7)
)

// An installed app's limit: its owners may read this many kinds of
// developer keys within appBurstWindow before it is asked about. An
// editor's extensions each read one kind of their own when they start
// (git or ssh at a fetch, a cloud toolkit, Docker: three at most in the
// test's working day, re-check 5); a plug-in sweeping your keys reads them
// back to back (six kinds in 30 seconds). Per day there is no limit for an
// app: a working day of pushes and deploys from an editor is many reads of
// a few kinds.
// unknownWho is who the reads whose starter ABA couldn't see are, in an
// alert: one count for each account (B1 of re-check 5).
const unknownWho = "a program whose starter ABA couldn't see"

const (
	appBurstKinds  = 4
	appBurstWindow = 2 * time.Minute
)

// An app installed just for you whose question nobody answered: its
// third different kind of key within userAppHeldWindow is held (the same
// question); kinds one and two are told. Unanswered, it is told again each
// day it reads keys (re-check 6 short look, LATER 1: a signed program put
// in a per-user folder and started by the system has nothing above it to
// judge).
const (
	userAppHeldKinds  = 3
	userAppHeldWindow = 24 * time.Hour
)

// starterAsk is something the person set up that an owner's read is
// counted under, and asked about at its limit.
type starterAsk struct {
	kind  string     // askCommand, askJob, askApp
	name  string     // "deploy.sh", "npm run deploy", "make deploy", "VS Code"
	where string     // its folder, the scheduler, the app's maker
	line  budgetLine // what its reads are counted under
	// prog is what Always allow on it allows: the identity as it is now
	// (a script's content, a project file's and the entry, a job's entry
	// and script, an app's maker). With progOnce in it: nothing lasting
	// to key on (code given on the command line, input piped in).
	prog string
}

// commandAsk is the question for cmd, a command typed into a terminal
// (the shell's child on the owner's chain), or nil when it earns none:
// from where stealers come, or a package's install step.
func (e *Engine) commandAsk(cls *classify.Classifier, cmd procinfo.Ancestor, user string) *starterAsk {
	if e.fromDrop(cls, cmd.Image) {
		return nil
	}
	id := e.identity(cmd)
	if id.script != "" && e.fromDrop(cls, id.script) {
		return nil
	}
	return &starterAsk{kind: askCommand, name: id.name, where: id.where, prog: id.prog,
		line: budgetLine{key: "command:" + user + "|" + strings.ToLower(id.stable) + "|" + progTag(id.prog), who: id.name}}
}

// jobAsk is the question for job, the program a scheduler started
// (runner: what the scheduler is called), or nil from where stealers come.
func (e *Engine) jobAsk(cls *classify.Classifier, job procinfo.Ancestor, runner, user string) *starterAsk {
	if e.fromDrop(cls, job.Image) {
		return nil
	}
	id := e.identity(job)
	if id.script != "" && e.fromDrop(cls, id.script) {
		return nil
	}
	entry := e.cmdlineOf(job)
	if strings.Contains(id.prog, progOnce) {
		// (A scheduler's entry that gives a shell its commands, "sh -c
		// 'git pull && aws s3 sync …'", is that entry: its words are what
		// the job is, as a script's content is.)
		cmd := entry
		if cmd == "" {
			return nil
		}
		sum := sha256.Sum256([]byte(cmd))
		id.prog = strings.ToLower(job.Image) + "\x00the entry\x00" + hex.EncodeToString(sum[:])
		id.stable, id.name = job.Image+"|"+cmd, shortCmd(cmd)
	}
	// (The entry: the command the scheduler runs, as its crontab line,
	// launchd property list, timer unit or task names it. Another entry
	// running the same script is asked about on its own.)
	sum := sha256.Sum256([]byte(entry))
	prog := "job\x00" + runner + "\x00" + hex.EncodeToString(sum[:]) + "\x00" + id.prog
	return &starterAsk{kind: askJob, name: id.name, where: runner, prog: prog,
		line: budgetLine{key: "job:" + user + "|" + strings.ToLower(runner+"|"+id.stable) + "|" + progTag(prog), who: "your scheduled job " + id.name}}
}

// appAsk is the question for app, an installed app (appAnchor) that
// started the owner: counted under its own lineage, asked about by its
// maker.
func (e *Engine) appAsk(cls *classify.Classifier, app procinfo.Ancestor, sig provenance.Result, user string) *starterAsk {
	line := e.lineageOf(cls, classify.Verdict{}, app.PID, app.CreateTime, app.Image, sig, user)
	name := appName(app.Image)
	line.who, line.app = name, false
	key := "app\x00" + strings.ToLower(sig.Signer)
	if !sig.Valid || sig.Signer == "" {
		key = "app\x00" + strings.ToLower(app.Image) + "\x00" + hashFile(app.Image)
	}
	return &starterAsk{kind: askApp, name: name, where: sig.Signer, prog: key, line: line}
}

// userAppAsk is the question for app, an app installed just for you
// (per-user folders, its maker verified: appAnchor): asked about at its
// first kind of key, each further kind told once, never held (round 7,
// re-check 6). The answer is for its maker (the signature's: a Developer
// ID team, a Windows publisher), the app (its signing identifier on macOS,
// its product name on Windows) and where it is installed (the app's own
// folder): an update keeps it; another program put there, or the same app
// elsewhere, is asked about again.
func (e *Engine) userAppAsk(app procinfo.Ancestor, sig provenance.Result, user string, homes []string) *starterAsk {
	name := appName(app.Image)
	id := sig.ID
	if id == "" {
		id = provenance.ProductName(app.Image)
	}
	if id == "" {
		id = name
	}
	prog := "userapp\x00" + strings.ToLower(sig.Signer) + "\x00" + strings.ToLower(id) + "\x00" + strings.ToLower(appRoot(app.Image, homes))
	return &starterAsk{kind: askUserApp, name: name, where: sig.Signer, prog: prog,
		line: budgetLine{key: "userapp:" + user + "|" + progTag(prog), who: name}}
}

// appRoot is the folder an app installed just for you lives in, as it
// stays across its updates: the app's own folder (GitHub Desktop's, whose
// updates go into app-<version> below it), else the first folder below
// the per-user apps folder (~/Applications/Code.app, Programs\Microsoft VS
// Code, Toolbox's apps\<app>, whose builds go below it); the program's own
// file when neither.
func appRoot(image string, homes []string) string {
	for _, h := range homes {
		for _, d := range perUserApps[runtime.GOOS] {
			base := filepath.Join(h, filepath.FromSlash(d))
			rel, err := filepath.Rel(base, image)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				continue
			}
			if appOwnFolder[d] {
				return base
			}
			first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
			return filepath.Join(base, first)
		}
	}
	return image
}

// appOwnFolder are the per-user apps folders that are one app's own.
var appOwnFolder = map[string]bool{`AppData\Local\GitHubDesktop\`: true}

// progTag is a short tag of what an allowance would be for (prog): part
// of a script's or job's count, so a changed script, project file or
// entry starts a count of its own and is asked about again.
func progTag(prog string) string {
	sum := sha256.Sum256([]byte(prog))
	return hex.EncodeToString(sum[:8])
}

// starterID is what a typed command or a job is, for counting and asking.
type starterID struct {
	stable string // what its reads are counted under (no content: an edited script keeps its count)
	prog   string // what Always allow allows (its content in it)
	name   string // in words
	where  string // its folder
	script string // the file it runs, if any (to look at where it comes from)
}

// identity is what process p (a typed command, a job) is: a runner by its
// project file and entry (npm run deploy, make deploy), an interpreter by
// its script (progID: the script's content), any other program by its
// file and content.
func (e *Engine) identity(p procinfo.Ancestor) starterID {
	cmd := e.cmdlineOf(p)
	f := splitArgs(cmd)
	base := strings.TrimSuffix(strings.ToLower(baseName(p.Image)), ".exe")
	dir := processDir(p.PID)
	if p.CreateTime != 0 && e.Ops.CreateTime(p.PID) != p.CreateTime {
		dir = "" // (gone: its folder can't be asked)
	}
	// make: the makefile it reads, and the targets.
	if base == "make" || base == "gmake" || base == "mingw32-make" {
		mf, targets := "", []string{}
		for i := 1; i < len(f); i++ {
			switch a := f[i]; {
			case (a == "-f" || a == "--file" || a == "--makefile") && i+1 < len(f):
				mf = f[i+1]
				i++
			case strings.HasPrefix(a, "-") || strings.Contains(a, "="):
			default:
				targets = append(targets, a)
			}
		}
		if mf == "" && dir != "" {
			for _, n := range []string{"GNUmakefile", "makefile", "Makefile"} {
				if fileExists(filepath.Join(dir, n)) {
					mf = filepath.Join(dir, n)
					break
				}
			}
		}
		if mf != "" && !filepath.IsAbs(mf) && dir != "" {
			mf = filepath.Join(dir, mf)
		}
		name := strings.TrimSpace("make " + strings.Join(targets, " "))
		if h := hashFile(mf); h != "" {
			r := realPath(mf)
			return starterID{stable: p.Image + "|" + r + "|" + strings.Join(targets, " "), prog: strings.ToLower(p.Image) + "\x00" + r + "\x00" + h + "\x00" + strings.Join(targets, " "),
				name: name, where: filepath.Dir(r), script: r}
		}
		return starterID{stable: p.Image, prog: strings.ToLower(p.Image) + "\x00" + progOnce + pidCT(p), name: name, where: dir}
	}
	// npm, yarn, pnpm, bun run …: the project's package.json and the entry.
	if entry, ok := runnerEntry(base, scriptOf(cmd), f); ok {
		pj := ""
		if dir != "" {
			pj = filepath.Join(dir, "package.json")
		}
		runner := runnerName(base, scriptOf(cmd))
		name := strings.TrimSpace(runner + " run " + entry)
		if h := hashFile(pj); h != "" {
			r := realPath(pj)
			return starterID{stable: runner + "|" + r + "|" + entry, prog: runner + "\x00" + r + "\x00" + h + "\x00" + entry, name: name, where: filepath.Dir(r), script: r}
		}
		return starterID{stable: runner, prog: runner + "\x00" + progOnce + pidCT(p), name: name, where: dir}
	}
	// An interpreter or a shell: its script (the engine's progID: the
	// script's real file and content; code given or piped: that process
	// only).
	if classify.Runtime(p.Image) {
		prog := e.progID(p.PID, p.Image)
		if _, rest, ok := strings.Cut(prog, "\x00"); ok && !strings.HasPrefix(rest, progOnce) && !strings.HasPrefix(rest, "-m ") {
			script, _, _ := strings.Cut(rest, "\x00")
			return starterID{stable: p.Image + "|" + script, prog: prog, name: baseName(script), where: filepath.Dir(script), script: script}
		}
		return starterID{stable: p.Image, prog: prog, name: baseName(p.Image), where: dir}
	}
	// Any other program: its file, as it is now.
	h := hashFile(p.Image)
	if h == "" {
		return starterID{stable: p.Image, prog: strings.ToLower(p.Image) + "\x00" + progOnce + pidCT(p), name: baseName(p.Image), where: filepath.Dir(p.Image)}
	}
	return starterID{stable: p.Image, prog: strings.ToLower(p.Image) + "\x00" + h, name: baseName(p.Image), where: filepath.Dir(p.Image), script: p.Image}
}

// runnerEntry is the entry a package runner was told to run ("deploy" in
// npm run deploy, yarn deploy), ok false when p isn't one.
func runnerEntry(base, script string, f []string) (string, bool) {
	s := strings.ToLower(filepath.ToSlash(script))
	node := base == "node" || base == "nodejs"
	is := (node && (strings.HasSuffix(s, "/npm-cli.js") || strings.HasSuffix(s, "/yarn.js") || strings.HasSuffix(s, "/yarn.cjs") ||
		strings.HasSuffix(s, "/pnpm.cjs") || strings.HasSuffix(s, "/pnpm.mjs"))) || base == "npm" || base == "yarn" || base == "pnpm" || base == "bun"
	if !is {
		return "", false
	}
	var words []string
	for i := 1; i < len(f); i++ {
		a := f[i]
		if strings.HasPrefix(a, "-") || (node && strings.EqualFold(filepath.ToSlash(a), filepath.ToSlash(script))) {
			continue
		}
		words = append(words, a)
	}
	if len(words) >= 2 && (words[0] == "run" || words[0] == "run-script") {
		return words[1], true
	}
	if len(words) >= 1 && base != "npm" && !strings.HasSuffix(s, "/npm-cli.js") && words[0] != "install" && words[0] != "add" && words[0] != "i" {
		return words[0], true // (yarn deploy, pnpm deploy, bun deploy)
	}
	return "", false
}

func runnerName(base, script string) string {
	if base == "node" || base == "nodejs" {
		n := strings.ToLower(baseName(script))
		for _, r := range []string{"npm", "yarn", "pnpm"} {
			if strings.HasPrefix(n, r) {
				return r
			}
		}
	}
	return base
}

// cmdlineOf is p's command line, from its process or ABA's record when
// it has exited.
func (e *Engine) cmdlineOf(p procinfo.Ancestor) string {
	if p.CreateTime != 0 && e.Ops.CreateTime(p.PID) != p.CreateTime {
		return e.Ops.RecordedCommandLine(p.PID, p.CreateTime)
	}
	if c := e.Ops.CommandLine(p.PID); c != "" {
		return c
	}
	return p.CmdLine
}

func pidCT(p procinfo.Ancestor) string {
	return strconv.FormatUint(uint64(p.PID), 10) + ":" + strconv.FormatInt(p.CreateTime, 10)
}

// shortCmd is a command line in a few words, for the question.
func shortCmd(cmd string) string {
	cmd = strings.Join(strings.Fields(cmd), " ")
	if len(cmd) > 60 {
		cmd = cmd[:57] + "…"
	}
	return cmd
}

// hashFile is the SHA-256 of a file's content now ("" if it can't be read,
// or is past 64 MB: then there's nothing to key a lasting answer on).
func hashFile(path string) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<20 {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fromDrop reports whether file comes from where stealers come from: a
// folder you marked untrusted, Downloads or a temporary folder, a file the
// system marks as downloaded. Such a typed command or job earns no
// question: its reads are its own.
func (e *Engine) fromDrop(cls *classify.Classifier, file string) bool {
	if file == "" {
		return false
	}
	if cls != nil && cls.IsUntrusted(file, 0) {
		return true
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()
	var u config.UserInfo
	if cfg != nil {
		u = cfg.User
	}
	if dropPlace(u, file) != "" || dropZone(file) {
		return true
	}
	return cls != nil && cls.Downloaded != nil && cls.Downloaded(file)
}

// appName is an app as people call it: its bundle's name on macOS
// ("Visual Studio Code"), its file's name elsewhere ("Code").
func appName(image string) string {
	p := filepath.ToSlash(image)
	if i := strings.Index(p, ".app/"); i > 0 {
		return strings.TrimSuffix(baseName(p[:i+4]), ".app")
	}
	return strings.TrimSuffix(baseName(image), filepath.Ext(image))
}

// jobRunner names the scheduler a is, when it is one that runs jobs the
// person sets up ("" otherwise): cron and its kin, the service managers
// (launchd, systemd: only where ABA's record saw them start the job, see
// ownerStarter), Windows' Task Scheduler.
func (e *Engine) jobRunner(cls *classify.Classifier, a procinfo.Ancestor) string {
	if a.Image == "" || (cls != nil && !cls.SystemBinary(a.Image) && !vouchedPlace(cls, a.Image, e.ancestorSig(a))) {
		return ""
	}
	n := strings.ToLower(baseName(a.Image))
	switch n {
	case "cron", "crond", "anacron", "atd", "fcron", "cronie":
		return "cron"
	case "launchd":
		return "launchd"
	case "systemd":
		return "systemd"
	case "taskeng.exe", "taskhostw.exe":
		return "Task Scheduler"
	case "svchost.exe":
		if strings.Contains(strings.ToLower(e.cmdlineOf(a)), "schedule") {
			return "Task Scheduler"
		}
	}
	return ""
}

// reparenter reports whether a is what takes over a process whose parent
// went away (init, launchd, a user's systemd): a chain that ends there
// says nothing about who started the process unless ABA's record does.
func reparenter(a procinfo.Ancestor) bool {
	n := strings.ToLower(baseName(a.Image))
	return a.PID == 1 || n == "launchd" || n == "init" || n == "systemd"
}

// kindsWithin is how many kinds of developer keys before and u hold that
// were read within w of u (u's own kind included).
func kindsWithin(before []budgetUnit, u budgetUnit, w time.Duration) int {
	kinds := map[string]bool{}
	if devUnit(u.key) {
		kinds[u.key] = true
	}
	for _, x := range before {
		if devUnit(x.key) && u.at.Sub(x.at) <= w && u.at.Sub(x.at) >= 0 {
			kinds[x.key] = true
		}
	}
	return len(kinds)
}

// askOver reports whether a's read of u (before: what its line read before)
// is past its limit, or, for a job, the first time it reads u (asked once,
// never again for that kind: budgetBook.asked).
func (e *Engine) askOver(a *starterAsk, before []budgetUnit, u budgetUnit) bool {
	switch a.kind {
	case askApp:
		return kindsWithin(before, u, appBurstWindow) >= appBurstKinds
	case askJob:
		return !e.budget.wasAsked(a.prog, u.key)
	case askUserApp:
		// (Told once a day per kind, unanswered; the third kind within a
		// day held: userAppHeld.)
		return userAppHeld(before, u) || !e.budget.wasAsked(a.prog+"\x00"+u.at.Format("2006-01-02"), u.key)
	}
	return budgetOver(before, u)
}

// userAppHeld reports whether u, read by an app installed just for you
// whose question is unanswered, is its third kind within a day (before:
// what its line read before).
func userAppHeld(before []budgetUnit, u budgetUnit) bool {
	return kindsWithin(before, u, userAppHeldWindow) >= userAppHeldKinds
}

// askWords is a held or told read under a's question, in words (the
// alert's first reason; the app says it in the page's language from the
// mark: words.js budgetWhy).
func askWords(kind, name, where string, read []string) string {
	what := strings.Join(read, ", ")
	n := len(read)
	kinds := "your keys"
	switch {
	case n == 1:
		kinds = what // (its name says whose: "your SSH keys")
	case n == 2:
		kinds = "two kinds of your keys"
	case n == 3:
		kinds = "three kinds of your keys"
	default:
		kinds = strconv.Itoa(n) + " kinds of your keys"
	}
	if n > 1 {
		kinds += ": " + what // (one kind: its name is said already)
	}
	switch kind {
	case askJob:
		return "Your scheduled job " + name + " (" + where + ") used " + kinds + ". If you set up this job, press \"This is my scheduled job: always allow\": ABA asks again only if the job or its script changes. If you didn't, kill it and remove the job"
	case askUserApp:
		return name + " (" + where + "), installed just for you, used " + what + ". If that was you, press Always allow for this app"
	case askApp:
		return name + " (by " + where + ") used " + kinds + ", within a minute or two. Something inside it, an extension or a plug-in, can do that. If that's what you were doing, press Always allow for this app; if not, kill it and look at what you added to " + name
	}
	in := ""
	if where != "" {
		in = " in " + where
	}
	return "A script you started, " + name + in + ", used " + kinds + " today. If that's what it does, press Always allow: ABA asks again if it changes. If you didn't start it, kill it"
}

// askTitle is the alert's title for a's question.
func askTitle(kind, name string, n int) string {
	what := "your keys"
	if n >= 2 {
		what = strconv.Itoa(n) + " kinds of your keys"
	}
	switch kind {
	case askJob:
		return "Your scheduled job " + name + " used " + what
	case askUserApp:
		return name + ", installed just for you, used " + what
	case askApp:
		return name + " used " + what + " at once"
	}
	return "A script you started, " + name + ", used " + what
}
