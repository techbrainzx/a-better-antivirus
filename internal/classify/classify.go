// Package classify decides how suspicious a bait reader is.
//
// The key insight: stealers almost always run as unsigned executables from
// user-writable folders (Temp, AppData, Downloads), or through script hosts and
// "living off the land" binaries. Malware without admin rights cannot write to
// Program Files or Windows, so location + signature is a strong, cheap signal.
//
// The reasoning in this file is the same on every operating system: your own
// rules, the built-in exceptions, the real app reading its own decoy, script
// hosts and runtimes, then where the program lives and who vouches for it.
// What differs is the data it reasons with, in rules_<os>.go: which programs
// are script hosts and runtimes, which folders only administrators can write
// to, what the operating system's own programs look like, how paths and
// command lines are written, and the wording of the final verdict.
package classify

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/untrusted"
)

// Bait is what the classifier needs to know about the touched bait.
type Bait struct {
	ID          string
	OwnerExes   []string // genuine app executables for a decoy (lowercase)
	OwnerSigner string   // substring of the genuine app's signer
	// OwnerDirs are the folders the genuine app installs into. Its name and
	// signature aren't enough to be "the real app": anyone can copy the
	// genuine, signed executable somewhere else and run their own DLL in it.
	// (Program Files always counts. Empty: any location.)
	OwnerDirs []string
	// OwnerInstalled: the genuine app's own program is a build its maker
	// doesn't sign (LibreWolf on Windows). It counts as the app only in its
	// own install folder where only an administrator can put it, while it
	// keeps the gentle treatment for installed software (the engine's
	// realOwner). Never its name alone.
	OwnerInstalled bool `json:"-"`
	// Unadopted: the bait is a fake profile inside the real app's own data
	// that the app hasn't taken up. The app has no reason to open it, so its
	// read isn't "the owner reading its own data".
	Unadopted bool
	SharedSDK bool // read by a vendor SDK's default credential lookup (see baits.Spec)
	// Secret is what kind of secret the bait stands for (SecretOf; "" for
	// one of no kind ABA knows), Path the file of it that was opened: what
	// a program of a kind ABA knows is weighed against (see readers.go).
	Secret string
	Path   string
}

type Verdict struct {
	Tier       config.Tier `json:"tier"`
	Ignored    bool        `json:"ignored,omitempty"`
	Reasons    []string    `json:"reasons"`
	DecoyOwner bool        `json:"decoyOwner,omitempty"` // the real app this decoy imitates is now installed
	Builtin    bool        `json:"builtin,omitempty"`    // Defender / Windows Search: never escalated
	Temporary  bool        `json:"-"`                    // never cache a temporary pass for another open
	ByRule     bool        `json:"byRule,omitempty"`     // ignored because of one of your rules
	ByScanner  bool        `json:"byScanner,omitempty"`  // that rule: "This is my scanner" (scanner.go)
	Swept      []string    `json:"swept,omitempty"`      // bait IDs it went through (a sweep: several apps' data)
	Evasion    bool        `json:"evasion,omitempty"`    // it used a trick meant to dodge detection
	// Host: the genuine browser opened a fake profile it doesn't know (see
	// Bait.Unadopted): something is running inside it. What the engine does
	// about that depends on which browser it is: one started hidden, suspended
	// or by an untrusted program is a stealer's throwaway copy, the window
	// you're using is yours (see engine's host policy).
	Host bool `json:"host,omitempty"`
	// KeepRunning: never freeze or kill it, whatever the response for its
	// tier says (it's the browser you're using: its internet is cut instead).
	// Only the engine sets it, for a Host verdict.
	KeepRunning bool `json:"keepRunning,omitempty"`
	// OnScreen: a browser frozen whole because an untrusted program or
	// script started it had a window on your screen (it may have been your
	// own): the alert says so plainly. Only the engine sets it.
	OnScreen bool `json:"onScreen,omitempty"`
	// StartedBy names what started such a browser (a script's or program's
	// file name), StartedWhere where it is: "downloads", "desktop", "temp",
	// or a folder's path. For the app to say it in its own language.
	StartedBy    string `json:"startedBy,omitempty"`
	StartedWhere string `json:"startedWhere,omitempty"`
	// Agent names the coding agent behind the read (Claude Code, Cursor…),
	// when it's one ABA trusts (see agents.go).
	Agent string `json:"agent,omitempty"`
	// AgentScoped names the coding agent whose trust didn't cover this read
	// (agentScope: judged like any program's): still that agent's read, so
	// counted under the agent's own lineage, never the terminals'.
	AgentScoped string `json:"-"`
	// NoStop: never freeze, kill or cut off the program, at any protection
	// level, whatever the response for its tier says. ABA only notes the
	// read (or, for a warning, tells you). Set for a coding agent at work;
	// a verdict that something else turns critical (a sweep the agent isn't
	// exempt from, a trick) is a new verdict without it.
	NoStop bool `json:"noStop,omitempty"`
	// Privilege names the way around the administrator prompt the reader
	// got its rights by ("fodhelper.exe", "CMSTPLUA"…; see
	// Classifier.ElevatedByTrick): it gets none of the passes ABA gives an
	// administrator's own programs. Set with Evasion.
	Privilege string `json:"elevation,omitempty"`
	// FakedParent is the program a program nobody vouches for made the
	// reader (or what led to it) look started by, naming it as the parent
	// (Windows: see byFakedParent): its file name, "" if none.
	FakedParent string `json:"fakedParent,omitempty"`
	FakedBy     string `json:"fakedBy,omitempty"` // the program that really started it, by file name
	// Typed: run from a terminal someone types into (a command you may
	// have typed yourself). On a Mac the tool typed (cat) is often done
	// before ABA hears of it, and the read is put down to the shell it
	// ran in (Process.Opener names the tool): the alert's words name the
	// tool then, not the shell (alerts.ShownName).
	Typed bool `json:"typed,omitempty"`
	// Session: for a Typed verdict, the shell the command was typed into;
	// for a coding agent's (Agent), the agent's own process. A typed
	// command gets the mild treatment for its first bait only: the engine
	// counts the baits read through one session, and a second one makes
	// it critical (see engine's typedTwice). Not saved.
	Session procinfo.Ancestor `json:"-"`
	// NativeAgentPID is the verified native reader when Session is an npm
	// launcher. Only the second-bait rule needs this distinction. Keep the
	// launcher as the session for its commands and for network monitoring.
	NativeAgentPID uint32 `json:"-"`
	// AgentPackage: for an agent installed with npm (Session is its
	// Node.js), its package folder: where its bundled search program is.
	AgentPackage string `json:"-"`
	// ExitedStarter: critical because of the program that started the
	// reader (an unsigned program in your folders that had a system tool,
	// a runtime or Git's cat read the bait for it), which had exited: found
	// in ABA's record of process starts, not among the running programs.
	// Its PID then (perhaps someone else's by now), its file, and when it
	// started where the record knows. When the reader is gone too, the
	// engine makes this the caught program and the reader what it opened
	// the bait with (alerts.Process.Opener). Not saved.
	ExitedStarter *procinfo.Ancestor `json:"-"`
	// UnseenStarter: critical because the program that started the reader
	// quit before ABA could see which it was (Linux: see takenOver).
	UnseenStarter *UnseenStarter `json:"unseenStarter,omitempty"`
	// Starter: the same, for a starter still running (its PID and when it
	// started): critical because of the program that had the reader (a
	// system tool) read the bait for it. When the reader is held frozen,
	// the engine makes the starter the caught program (exitedstarter.go).
	// Not saved.
	Starter *procinfo.Ancestor `json:"-"`
	// TypedTwice: critical because a command typed at a terminal (or run
	// by a coding agent) opened a second bait right after a first one.
	// The app and notifications say it in the person's language.
	TypedTwice *TwiceMark `json:"typedTwice,omitempty"`
	// Copied: a warning about a command typed at a terminal that copies
	// or archives a whole folder named on its own command line (rsync,
	// tar, zip -r, ditto, cp -R, robocopy, xcopy), baits and all: it went
	// on past its first bait without being frozen (see engine's
	// typedtwice.go). The app and notifications say it in the person's
	// language.
	Copied *CopyMark `json:"copied,omitempty"`
	// AgentSearch: a warning, not a freeze, about a coding agent's own broad
	// search that reached one of ABA's trap documents outside a project:
	// the engine ends that one search command (never the agent) and counts
	// it; another such search by the same agent session soon after is
	// critical (classify's agentsearch.go, engine's agentsearch.go).
	AgentSearch *AgentSearchMark `json:"agentSearch,omitempty"`
	// Budget: held past its one look ("Was this you?"): what read, what it
	// read today (engine's budget.go). nil: none.
	Budget *BudgetMark `json:"budget,omitempty"`
	// Lineage is what the engine's budget counted the read under (in
	// memory only; BudgetMark has it for a held read).
	Lineage string `json:"-"`
	// Reader is what people call the program ("Notepad"), when ABA knows
	// what kind of program it is (see readers.go).
	Reader string `json:"reader,omitempty"`
	// ReaderKeeps: that known program is a backup or a cloud drive keeping
	// your folders (reading all your files is its job): the budget counts
	// your bait files as one unit for it only.
	ReaderKeeps bool `json:"readerKeeps,omitempty"`
	// App is the packaged app the reader is part of, by its own name (a
	// Flatpak app's: "Pika Backup", when its borg reads): the alert calls
	// the program that, the same every run, whatever tool of the app read
	// (alerts.ShownName). Seen while the reader ran: it stays when it has
	// exited since.
	App string `json:"app,omitempty"`
	// Container is the toolbox or distrobox container the reader ran in,
	// by its name and kind ("fedora-toolbox-45 toolbox"), "" if none: the
	// label of a rule that trusts it (its file's path differs every run).
	Container string `json:"container,omitempty"`
	// Flatpak: the reader runs from a --user Flatpak's folder (Linux:
	// classify's flatpakuser_linux.go): the app ID that folder claims, for
	// the person's language.
	Flatpak *FlatpakMark `json:"flatpak,omitempty"`
	// Yours: you opened the bait yourself (from the desktop's file
	// manager, in the program it opens such files in): only noted.
	Yours bool `json:"yours,omitempty"`
	// Unusual: a program ABA knows the kind of opened a kind of secret it
	// never has a reason to (Notepad and Chrome's saved passwords).
	Unusual bool `json:"unusual,omitempty"`
	// Blocked: the program is on ABA's blocklist (the person said "Not
	// mine" to it, see the alert): critical whatever it is, frozen
	// at once. HighAlert: only for a while (a normal program something
	// ran inside of).
	Blocked   bool `json:"blocked,omitempty"`
	HighAlert bool `json:"highAlert,omitempty"`
	// RealData: the program read your real data, not a bait, and was
	// judged because "Protect my real data" is on (see the engine's
	// realread.go). Only the engine sets it.
	RealData *RealMark `json:"realData,omitempty"`
	// Dispute: with Blocked, when "Not mine" was pressed and on what (the
	// app and notifications say it in the person's language).
	Dispute *DisputeMark `json:"notMine,omitempty"`
	// Strike: a program told about mildly for opening a bait went on to
	// contact a place stealers send what they take to (critical, frozen),
	// or to connect straight to an internet address on an unusual port
	// (Kind "direct": still a warning, told about again). See the
	// engine's strike.go.
	Strike *StrikeMark `json:"strike,omitempty"`
	// Honey: it looked up one of the made-up servers only ABA's decoys
	// name (see the engine's honey.go).
	Honey *HoneyMark `json:"honey,omitempty"`
	// Remote: critical because it was opened while someone was connected
	// from outside through a remote tool (see RemoteMark). Only the engine
	// sets it.
	Remote *RemoteMark `json:"remote,omitempty"`
	// SessionCut: a program caught on its own, started during a live
	// incoming remote session, whose session was cut with it (the engine's
	// outrightInSession). Its answer "It was me" says the session was the
	// person's own, as for a Remote catch.
	SessionCut *RemoteMark `json:"sessionCut,omitempty"`
	// Untrusted: critical because it runs from a folder the person marked
	// untrusted, or something from one started it (see untrusted.go).
	Untrusted *UntrustedMark `json:"untrusted,omitempty"`
	// Installed: critical because, though it sits where installed software
	// goes, nothing shows it was installed normally and something shows it
	// wasn't (see installed.go).
	Installed *InstallMark `json:"installed,omitempty"`
	// NotBackup: a copy tool that is almost a backup you said was yours,
	// and how this run differs (BackupMiss): the alert says it in your
	// language. nil: none.
	NotBackup *BackupDiff `json:"notBackup,omitempty"`
	// LetRun: a run you let go on that has now done something of another
	// kind (see LetRunMark). nil: none.
	LetRun *LetRunMark `json:"letRun,omitempty"`
	// Known: critical because the fingerprint lookup ABA made after an
	// earlier catch of the same file says it's known malware (see
	// Classifier.Known): the source's words.
	Known string `json:"known,omitempty"`
}

// FlatpakMark is what a reader in a --user Flatpak's folder is (see
// flatpakuser_linux.go): the app ID the folder claims, and its own file's name
// (File) or the runtime's program running code from it (Via); By, the
// reader when that program only started it.
type FlatpakMark struct {
	// FileCommit and FileSHA256 relate only the inspected file to a
	// signed system copy. The writable deployment remains unverified.
	FileCommit string `json:"fileCommit,omitempty"`
	FileSHA256 string `json:"fileSha256,omitempty"`
	Changed    bool   `json:"changed,omitempty"`
	ID         string `json:"id"`
	File       string `json:"file,omitempty"`
	Via        string `json:"via,omitempty"`
	By         string `json:"by,omitempty"`
}

// StrikeMark is what a second strike is about: the bait it opened first
// (Bait, its ID; BaitName in English), the place it contacted after
// (Place, the upload place's ID; Kind telegram, discord, drop or direct;
// Name the place in English words; Host the name or address it used), By
// the program that did the contacting when it isn't the one the alert is
// about (a program it started), and After how long after the bait.
type StrikeMark struct {
	Bait     string        `json:"bait"`
	BaitName string        `json:"baitName,omitempty"`
	Place    string        `json:"place,omitempty"`
	Kind     string        `json:"kind"`
	Name     string        `json:"name,omitempty"`
	Host     string        `json:"host,omitempty"`
	By       string        `json:"by,omitempty"`
	After    time.Duration `json:"after,omitempty"`
}

// HoneyMark is what a program caught by a honey host looked up: Host,
// named in the decoy Bait (its ID; BaitName its name); Driver, for a
// browser, who was driving it ("hidden-desktop", "remote:<what>",
// "debug": see the engine's honey.go).
type HoneyMark struct {
	Host     string `json:"host"`
	Bait     string `json:"bait"`
	BaitName string `json:"baitName,omitempty"`
	Driver   string `json:"driver,omitempty"`
}

// TwiceMark is what a TypedTwice verdict is about: the bait the command
// (or another command typed into the same terminal, or run by the same
// coding agent) opened First, then the Second one, by their IDs; Agent
// names the coding agent when one ran it ("" for a terminal).
type TwiceMark struct {
	First  string `json:"first"`
	Second string `json:"second"`
	Agent  string `json:"agent,omitempty"`
}

// AgentSearchMark is what an AgentSearch warning is about: the agent, the
// search program, and whether the engine ended it (Ended: false when the
// read was the agent's own process, which is never ended, or it had exited).
type AgentSearchMark struct {
	Agent string `json:"agent"`
	Tool  string `json:"tool"`
	Path  string `json:"path,omitempty"` // the trap file it reached
	// Self: the reader was the agent's own process (never ended).
	Self bool `json:"self,omitempty"`
	// InProject: the bait is in the agent's own project (one of the
	// person's baits there).
	InProject bool `json:"inProject,omitempty"`
	Ended     bool `json:"ended,omitempty"`
	// Refused: the watcher refused its open of the trap file, so nothing
	// of it was read (Linux; Windows for the agent's own process).
	Refused bool `json:"refused,omitempty"`
}

// BudgetMark is a read held past its one look (the engine's budget.go):
// the lineage it's counted under (Lineage, what Let it run allows for the
// day; Who, as the alert says it: "commands run in your terminals"), what
// it read today in order (Read: the held one last), the reading tool's kind
// ("sends", "archives", "copies", "runs", "viewer", "other"), the reading
// program's file name (Program) and whether it looked typed (a hint only).
type BudgetMark struct {
	Lineage string   `json:"lineage"`
	Who     string   `json:"who"`
	Read    []string `json:"read"`
	Tool    string   `json:"tool,omitempty"`
	Program string   `json:"program,omitempty"`
	Typed   bool     `json:"typed,omitempty"`
	// Image and Units: the program by its file and the units it read
	// today (the engine's keys): what Unfreeze once allows it, for a day.
	Image string   `json:"image,omitempty"`
	Units []string `json:"units,omitempty"`
	// Prog: the program as an allowance knows it: Image, or for an
	// interpreter Image and its script (the engine's progID).
	Prog string `json:"prog,omitempty"`
	// Week: held by its third unit in a week (not its second in a day).
	Week bool `json:"week,omitempty"`
	// Plain: before the hold, nothing but these reads was against it (the
	// verdict it was held from had no Verdict.ScannerDoubt). Only then may
	// a hold offer "This is my scanner" (trust/scanner.go).
	Plain bool `json:"plain,omitempty"`
	// Clear: a reader nothing vouches for (the judge rates it critical,
	// not typed, not an agent): told as a stealer, with no offer to let it
	// read for the day and no "Always allow".
	Clear bool `json:"clear,omitempty"`
	// Ask: the read was the key tools of something the person set up
	// themselves, told as one plain question ("A script you started …
	// used three kinds of your keys"), never as a stealer: "command" (a
	// command typed in a terminal, a script or a runner like npm run or
	// make), "job" (a scheduled job: cron, launchd, systemd, Task
	// Scheduler), "app" (an installed app and what runs inside it),
	// "userapp" (an app installed just for you, its maker verified: told
	// at each kind once, never held). AskName
	// is what it is ("deploy.sh", "npm run deploy", "VS Code"), AskWhere
	// where (its folder, the scheduler, the app's maker). Always allow on
	// it is for that script, job or app (Prog), as it is now.
	Ask      string `json:"ask,omitempty"`
	AskName  string `json:"askName,omitempty"`
	AskWhere string `json:"askWhere,omitempty"`
}

// AllowProg is the program an answer to m allows (Prog, or Image on a mark
// made before Prog was).
func (m *BudgetMark) AllowProg() string {
	if m.Prog != "" {
		return m.Prog
	}
	return m.Image
}

// AlwaysOffered: "Always allow this program for these stores" may be
// offered on m: a held read of a program by its file, not one told as a
// stealer, and, under your terminals, only for a command really typed (one
// a program ran in a terminal's group is not yours to allow for good).
func (m *BudgetMark) AlwaysOffered() bool {
	if m == nil || m.Image == "" || len(m.Units) == 0 || m.Clear {
		return false
	}
	// (No script file: input piped in, -c code. One process only, never
	// for good: the engine's progID.)
	if strings.Contains(m.Prog, "\x00this process only ") {
		return false
	}
	if m.Ask != "" {
		return true // (the person's own script, job or app: its question is answered for good)
	}
	return !strings.HasPrefix(m.Lineage, "terminal:") || m.Typed
}

// CopyMark is what a Copied warning is about: the tool (rsync), the
// folder named on its command line that holds the baits it read, and
// whether that's the person's whole home folder.
type CopyMark struct {
	Tool   string `json:"tool"`
	Folder string `json:"folder"`
	Home   bool   `json:"home,omitempty"`
	Away   string `json:"-"` // what it sends its copy to: never a warning (engine's copiedVerdict)
}

// Starter is who's behind a running process, judged the way a bait's
// reader is on this system: the hidden-desktop trap asks it of the program
// that started a browser out of sight (Classifier.Starter).
type Starter struct {
	Tier    config.Tier
	Reasons []string
	// Typed: run from a terminal someone types into.
	Typed bool
	// Trusted says why nothing is to be done about it, when that's for
	// reasons other than its tier: your rule, a coding agent ABA trusts.
	Trusted string
	// Culprit is the process in the chain nobody vouches for (critical).
	Culprit procinfo.Ancestor
}

// RealMark is what a RealData verdict is about: whose real data it read.
type RealMark struct {
	App  string `json:"app"`  // the app, as people call it ("Chrome", "Exodus")
	Kind string `json:"kind"` // baits.StoreBrowser, StoreWallet, StoreSession or StoreKeys
	// In: a wallet add-on's browser ("Chrome", with App "Phantom").
	In string `json:"in,omitempty"`
	// Also are the other apps whose real data it read just before: set when
	// it was caught by the standard level's rule (two or more apps' secrets
	// in a short time), the apps in the order it read them, App last.
	Also []RealApp `json:"also,omitempty"`
	// HadMs is how long, in milliseconds, it had them before the freeze
	// (from the read that gave it the last of them to the freeze): set
	// only when frozen, and the catch says it when it's more than a moment.
	HadMs int64 `json:"hadMs,omitempty"`
	// Look: the reader's one look of the day (the engine's budget.go):
	// told, with what to do if it wasn't you.
	Look bool `json:"look,omitempty"`
	// AddOn: the look was by the part of this coding agent's app that runs
	// add-ons (VS Code's Code Helper (Plugin)): noted in the history,
	// quietly (the engine's addonlook.go).
	AddOn string `json:"addOn,omitempty"`
	// Dev: the kind of developer secret App is ("ssh", "aws", "gcloud",
	// "azure", "kube", "docker", "registry", "git", "gpg"), "" for an
	// app's data. Within: how long it took to read them all. From: where
	// a reader caught for developer keys came from ("downloads", "temp",
	// "untrusted", "downloaded"). For the app to say it in its language.
	Dev    string        `json:"dev,omitempty"`
	Within time.Duration `json:"within,omitempty"`
	From   string        `json:"from,omitempty"`
	// Gone: it had already finished when ABA saw the reads (named from
	// ABA's record of program starts): what's frozen is what started it.
	Gone bool `json:"gone,omitempty"`
}

// RealApp is one app whose real data was read (see RealMark.Also).
type RealApp struct {
	App  string `json:"app"`
	Kind string `json:"kind"`
	Dev  string `json:"dev,omitempty"`
	In   string `json:"in,omitempty"` // (see RealMark.In)
}

// DisputeMark is the "Not mine" a Blocked verdict comes from: On what it
// was pressed (grab.sh, or the program), At when, Until when its high
// alert ends (zero: blocked for good).
type DisputeMark struct {
	On    string    `json:"on"`
	At    time.Time `json:"at,omitzero"`
	Until time.Time `json:"until,omitzero"`
}

// versionless is a program's name without the version it carries, "" when
// it carries none: node-22 and nodejs22 (Fedora's node, an alternatives
// link's target), python3.16 and python3.16t (free-threaded), perl5.40,
// php8.4, lua5.4, ruby3.5, python3.12.exe (the Windows Store's). The rule
// for runtimes on every system: a program is a runtime when the name of
// its own file (the system has already followed the links to it), with the
// version taken off, is a runtime's name; then what it runs is judged.
func versionless(name string) string {
	ext := ""
	if strings.HasSuffix(name, ".exe") {
		ext, name = ".exe", strings.TrimSuffix(name, ".exe")
	}
	n := name
	if l := len(n); l > 2 && (n[l-1] == 't' || n[l-1] == 'd' || n[l-1] == 'm') && n[l-2] >= '0' && n[l-2] <= '9' {
		n = n[:l-1] // python3.13t, python3.13d, python3.7m
	}
	b := strings.TrimRight(n, "0123456789.-_")
	if b == n || b == "" {
		return ""
	}
	return b + ext
}

// CopyTool reports whether name is one of the system's tools that only
// copy or pack files (robocopy, xcopy, tar, rsync, cp, ditto, zip): a
// backup runs one. It may still be one malware has do its reading (a
// script host, for the rules: see ScriptHost), but it runs no script of
// its own, so trusting it for one exact command is safe, and "It's mine"
// on one remembers the backup (trust.Rule).
func CopyTool(name string) bool {
	return copyTools[toolName(strings.ToLower(filepath.Base(name)))]
}

var copyTools = set("robocopy.exe", "xcopy.exe", "tar.exe", "tar", "bsdtar", "gtar", "rsync", "cp", "ditto", "zip", "cpio", "pax",
	"restic", "borg", "rclone", "duplicity", "rdiff-backup", "scp", "scp.exe", "rsync.exe", "restic.exe", "borg.exe", "rclone.exe", "duplicity.exe")

// ScriptHost reports whether name (an executable's file name) runs code it's
// given: what it does depends on the script, not on the program.
// On Windows that includes every lolbin (findstr, certutil: tools that
// read whatever they're told), not only the hosts of scripts.
func ScriptHost(name string) bool { return scriptHostIn(lolbins, runtimes, name) }

func scriptHostIn(lolbins, runtimes map[string]bool, name string) bool {
	n := toolName(strings.ToLower(filepath.Base(name)))
	return lolbins[n] || runtimes[n]
}

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// location is where a program lives, as far as who could have put it there.
type location int

const (
	locKernel       location = iota // no file: the kernel itself
	locSystem                       // the operating system's own folder
	locProgramFiles                 // where software gets installed, with administrator rights
	locUserWritable                 // anywhere a program running as you can write
)

// Classifier holds the environment and user rules.
type Classifier struct {
	Env        Env
	Ignore     []config.IgnoreRule
	TimedTrust []config.TimedTrust
	// Optional probes (nil: unknown). Hash returns a file's SHA-256 (for rules
	// pinned to one file), CommandLine a process's command line (for rules
	// pinned to one script), UserSession whether it runs in a user's session.
	Hash        func(image string) string
	CommandLine func(pid uint32) string
	UserSession func(pid uint32) bool
	// StarterOf is what started a copy or archive tool (pid, running
	// image): the script behind it, or the program that started it (the
	// system's scheduler for a timer or task). "" when not known. For a
	// rule that remembers a backup (config.IgnoreRule.Starter). Nil: such
	// rules never match.
	StarterOf func(pid uint32, image string) string
	// StarterCmdOf is that starter's own command line, as it was started
	// ("" not known); SentHosts where pid (and what it started) connected
	// since it started, as ABA's network record saw it (known false: the
	// record can't say). For the same rules; nil: not known.
	StarterCmdOf func(pid uint32, image string) string
	SentHosts    func(pid uint32) (hosts []string, known bool)
	DestNow      func(pid uint32, cmd string) (config.BackupDest, bool)
	// ExitedDest: for the reader that had ended (Exited), where that run
	// was sending as verified while it ran, for command cmd. Nil: unknown.
	ExitedDest      func(cmd string) (config.BackupDest, bool)
	skipDestination bool // only for explaining what caused a mismatch
	// ScriptOf is the script file a script host pid (running image) runs
	// now, a link followed ("" none, or not known): for a rule pinned to
	// one script (config.IgnoreRule.Script, scriptpin.go).
	ScriptOf func(pid uint32, image string) string
	// StartOf is when pid started (procinfo.CreateTime's unit; 0 not
	// known): for a rule kept for the rest of one run (IgnoreRule.Run).
	StartOf func(pid uint32) int64
	// Ancestors lists the processes that started pid, parent first: those
	// still running, and those that have exited (Exited set) where ABA's
	// record of what started what is sure of them; the list ends where
	// it isn't (never a process whose PID was someone else's). Verify checks a file's
	// signature (bounded and cached by the caller). Together they say who
	// started a signed scripting runtime (see byLauncher). Either nil: not
	// looked at.
	Ancestors func(pid uint32) []procinfo.Ancestor
	// StartsUnchecked says the kernel's own record of process starts
	// isn't running (Windows), so a starter only ABA's record's start
	// reports name couldn't be checked (procinfo.ReportOnly). nil: not
	// known.
	StartsUnchecked func() bool
	Verify          func(image string) provenance.Result
	// ScannerPass: the access being judged is a bait read by a run that
	// is still only scanning (no write, delete or send, nothing steering
	// it), so your "This is my scanner" rules may cover it (scanner.go).
	// The engine sets it on its own view for that one access; false
	// everywhere else.
	ScannerPass bool
	// ScannerCodeRefused, when set (with ScannerPass), is told when your
	// scanner's run isn't covered because other code is loaded into it
	// (scanner.go's scannerCodeWhy): the engine ends that run's pass.
	ScannerCodeRefused func(why string)
	// Environ is a process's environment (NAME=value), Product the product
	// name in a Windows program's version information: for telling a coding
	// agent at work from its program made to run someone else's code (see
	// agents_windows.go). Either nil: no agent is recognized on Windows.
	Environ func(pid uint32) []string
	// CodeFiles lists the program files a process runs code from (its
	// program and the libraries it loaded: procinfo.CodeFiles), for "This
	// is my scanner" on Windows (scanner.go). Nil: not known, and no
	// scanner's run is covered there.
	CodeFiles func(pid uint32) ([]string, error)
	// CodeMaps lists the files a process has mapped as code, as the kernel
	// has them mapped (procinfo.CodeMappings), for "This is my scanner" on
	// macOS (scanner_darwin.go). Nil: procinfo.CodeMappings itself.
	CodeMaps func(pid uint32) ([]procinfo.Mapped, error)
	Product  func(image string) string
	// Elevated reports whether a process runs as administrator: one that
	// got there by a way around the prompt is judged for that (see
	// elevation_windows.go). Nil: not looked at.
	Elevated func(pid uint32) bool
	// Armed names who wrote to one of the registry's hijack points (by
	// HijackPoint ID) lately ("" if no one ABA saw), for the alert about
	// what got its rights through it. TaskBorn reports whether the
	// scheduled task that starts image with cmdline was made by a stealer
	// at work, and says by whom (see TaskCreator). Either nil: not known.
	Armed    func(id string) string
	TaskBorn func(image, cmdline string) (why string, ok bool)
	// Downloaded reports whether a file carries a download mark (Windows:
	// the Mark of the Web). Only ever used to withhold a pass a program
	// would otherwise get (a script launcher pip made is never
	// downloaded), never to make a verdict worse. Nil: not looked at.
	Downloaded func(path string) bool
	// Born is when a file was made on this disk (zero: not known): how new
	// a signed runtime is where it sits (see carried_windows.go). Nil: not
	// looked at.
	Born func(path string) time.Time
	// Exited is the reader being judged, when it had exited before ABA
	// looked and ABA's record of process starts knows which process it
	// was (0: none). The engine sets it on a copy made for that one
	// decision, whose Ancestors come from that record: nothing is read off
	// its PID, perhaps someone else's by now (its command line), and the
	// rules that need it say so (see agents_windows.go).
	Exited uint32
	// Blocklist is what the person said "Not mine" to (config.BlockEntry):
	// checked before anything else, your ignore rules and the built-in
	// exceptions included.
	Blocklist []config.BlockEntry
	// Untrusted matches the folders the person marked untrusted (nil:
	// none); Marked is the service's record of processes something from
	// one started, noted as they started (so they stay untrusted after it
	// exits, on every system): the folder and the file from it behind
	// the process. Nil: not known. See untrusted.go.
	Untrusted *untrusted.Matcher
	Marked    func(pid uint32) (folder, from string, ok bool)
	Known     func(image string) (string, bool)
	// Registered reports whether an installer registered a product
	// installed in dir with the system (Windows' list of installed
	// programs), and which ("" if none). Siblings lists the other files
	// in dir (at most a few dozen): what a product put in its folder.
	// Either nil: not looked at (see installed_windows.go).
	Registered func(dir string) string
	Siblings   func(dir string) []string
	// ShellInput says where a shell takes its commands from beyond its
	// command line (Windows: a console, or a pipe or file a program
	// feeds it; started out of sight): see TypedWindow. Nil: not looked
	// at (then a shell is judged by its command line and what started
	// it alone).
	ShellInput func(pid uint32) procinfo.ShellInput
}

// SweepExempt reports whether a reader may go through many apps' baits:
// Defender and Windows Search, or a program you trusted for all baits (e.g. a
// backup tool, with `aba ignore add` or by trusting it from a sweep alert).
// Rules from trusting an app's single alert cover only that bait, so they
// don't exempt it. A genuine backup or antivirus tool (readers*.go) is
// exempt too. sig may be nil (not checked yet).
func (c *Classifier) SweepExempt(image string, pid uint32, sig *provenance.Result) bool {
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	if c.sweepsAllowed(image, pid) {
		return true
	}
	for _, p := range builtinIgnore {
		if Glob(c.Env.expand(p), image) && (sig == nil || sig.NotItsDoing() || (sig.Valid && osVendor(signer))) {
			return true
		}
	}
	for _, r := range c.Ignore {
		// (A backup you said was yours goes through every bait in its
		// folders: see config.IgnoreRule.Folders.)
		if (len(r.Baits) == 0 || len(r.Folders) > 0) && c.ruleCovers(r, image, pid, signer, sig != nil) {
			return true
		}
		if c.scannerCovers(r, image, pid, Bait{}, sig) {
			return true // (a scan, while it is one: scanner.go)
		}
	}
	// A backup, sync or antivirus tool ABA knows, checked to be the genuine
	// one (by its signature and where it's installed: see readers.go).
	return sig != nil && c.readerOf(image, pid, sig).kind == readerBackup
}

// SweepVouched: one of the person's rules covers this program (as it is
// now: its command, its script's fingerprint, every pin the rule has), and
// every one of units (the apps' data it read within the window, sweep
// units: bait IDs) is one that rule is for. Its reads are then what the
// person said was theirs, not a sweep: "It's mine" on a script that reads
// three kinds of keys lasted for two of them and the third was still "3
// different apps within 2 minutes" (final Mac test). A unit the rule
// doesn't name (one more app's data) is still a sweep.
func (c *Classifier) SweepVouched(image string, pid uint32, sig *provenance.Result, units []string) bool {
	if len(units) == 0 {
		return false
	}
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	for _, r := range c.Ignore {
		if len(r.Baits) == 0 || !c.ruleCovers(r, image, pid, signer, sig != nil) {
			continue
		}
		all := true
		for _, u := range units {
			if !r.CoversBait(u) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// BudgetExempt is SweepExempt without the mildness of who appears to have
// started it: a command typed at a terminal and a coding agent's reads
// aren't exempt here (the engine's budget gives them one look, as anyone).
// What reads everything as its job stays exempt: the system's own
// services, a security scanner, a backup, sync or file manager ABA knows
// (checked to be the genuine one), and your rules.
func (c *Classifier) BudgetExempt(image string, pid uint32, sig *provenance.Result) bool {
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	if c.sweepsKnown(image, pid) {
		return true
	}
	for _, p := range builtinIgnore {
		if Glob(c.Env.expand(p), image) && (sig == nil || sig.NotItsDoing() || (sig.Valid && osVendor(signer))) {
			return true
		}
	}
	for _, r := range c.Ignore {
		if (len(r.Baits) == 0 || len(r.Folders) > 0) && c.ruleCovers(r, image, pid, signer, sig != nil) {
			return true
		}
	}
	return sig != nil && c.readerOf(image, pid, sig).kind == readerBackup
}

// HasTricksRule reports whether any of your rules allows evasion-like reads.
func (c *Classifier) HasTricksRule() bool {
	for _, r := range c.Ignore {
		if r.Tricks {
			return true
		}
	}
	return false
}

// TricksAllowed reports whether one of your rules lets this program read
// baitID in a way that otherwise counts as evasion (config.IgnoreRule.Tricks).
// sig may be nil (not checked yet): rules that name a signer then don't match.
func (c *Classifier) TricksAllowed(image string, pid uint32, baitID string, sig *provenance.Result) bool {
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}
	for _, r := range c.Ignore {
		if r.Tricks && c.ruleMatches(r, image, pid, baitID, signer, sig != nil) {
			return true
		}
	}
	return false
}

// SystemBinary reports whether image lives where the operating system keeps
// its own programs (the Windows folder).
func (c *Classifier) SystemBinary(image string) bool {
	return c.Env.locate(image, 1) == locSystem
}

// FileManager reports whether image is the system's own file manager
// (Explorer, Finder, the desktop's file manager on Linux), where it's kept
// (only administrators can change it there): the program a person deletes
// or renames their files with.
func (c *Classifier) FileManager(image string) bool {
	if image == "" || c.UserWritable(image) {
		return false
	}
	for _, f := range systemFileManagers {
		if f = c.Env.expand(f); f == image || (paths.FoldsCase() && strings.EqualFold(f, image)) {
			return true
		}
	}
	return false
}

// OSVendorSigned reports whether sig is a valid signature of the operating
// system's own maker (Microsoft on Windows, Apple on macOS).
func OSVendorSigned(sig provenance.Result) bool { return sig.Valid && osVendor(sig.Signer) }

// SystemTool reports whether image (checked as sig) is one of the
// system's own programs, where only the system puts them: Apple's in the
// signed system volume on macOS, Microsoft's in System32 or SysWOW64 on
// Windows, a distribution package's in the system's program folders on
// Linux. An unsigned program, or a signed one anywhere else, is not.
func SystemTool(image string, sig provenance.Result) bool { return systemTool(image, sig) }

// securityVendors are the exact names security companies (antivirus and
// endpoint protection makers) sign their programs with, as Windows shows a
// signer, with the name to show. Exact, never a part of a name: "Preset
// Software Ltd" has "eset" in it, "Big Data Inc." "g data". A name that
// isn't listed just gets no sentence.
var securityVendors = map[string]string{
	"eset, spol. s r.o.": "ESET", "eset spol. s r.o.": "ESET",
	"ao kaspersky lab": "Kaspersky", "kaspersky lab jsc": "Kaspersky", "kaspersky lab": "Kaspersky",
	"bitdefender srl": "Bitdefender", "bitdefender s.r.l.": "Bitdefender",
	"avast software s.r.o.": "Avast", "avg technologies usa, llc": "AVG", "avg technologies cz, s.r.o.": "AVG",
	"gen digital inc.": "Gen Digital (Norton, Avast, AVG)", "nortonlifelock inc.": "Norton", "nortonlifelock inc": "Norton",
	"symantec corporation": "Symantec",
	"mcafee, llc":          "McAfee", "mcafee, inc.": "McAfee",
	"sophos ltd": "Sophos", "sophos limited": "Sophos",
	"trend micro, inc.": "Trend Micro", "trend micro inc.": "Trend Micro",
	"malwarebytes inc": "Malwarebytes", "malwarebytes inc.": "Malwarebytes", "malwarebytes corporation": "Malwarebytes",
	"f-secure corporation": "F-Secure", "withsecure oyj": "WithSecure",
	"panda security s.l.": "Panda Security", "panda security s.l.u.": "Panda Security",
	"g data cyberdefense ag": "G DATA", "g data software ag": "G DATA",
	"emsisoft ltd": "Emsisoft", "emsisoft gmbh": "Emsisoft",
	"crowdstrike, inc.": "CrowdStrike", "sentinelone inc.": "SentinelOne", "sentinel labs, inc.": "SentinelOne",
	"webroot inc.": "Webroot", "webroot inc": "Webroot",
	"avira operations gmbh & co. kg": "Avira", "avira operations gmbh": "Avira",
	"check point software technologies ltd.": "Check Point", "palo alto networks": "Palo Alto Networks",
	"palo alto networks, inc.": "Palo Alto Networks", "fortinet technologies (canada) ulc": "Fortinet", "fortinet inc": "Fortinet",
	"comodo security solutions, inc.": "Comodo", "xcitium, inc.": "Xcitium",
	"quick heal technologies limited": "Quick Heal", "k7 computing pvt ltd": "K7",
	"bullguard ltd": "BullGuard", "vipre security group": "VIPRE",
	"trellix, inc.": "Trellix", "musarubra us llc": "Trellix",
	"cylance, inc.": "Cylance", "carbon black, inc.": "Carbon Black",
	"beijing huorong network technology co., ltd.": "Huorong", "beijing qihu technology co., ltd.": "360",
	"heimdal security a/s": "Heimdal", "acronis international gmbh": "Acronis",
}

// SecurityVendor is the security company (antivirus maker) that sig is a
// valid signature of, by name ("" if none), going by the signer's exact
// name (case and spacing aside). It's for telling people, so they can
// judge a catch: ABA never trusts anything for it. (A certificate's name
// is checked by whoever issued it, so an exact name is hard to get for
// anyone but its company; a name that merely contains one isn't.)
func SecurityVendor(sig provenance.Result) string {
	if !sig.Valid || sig.Signer == "" {
		return ""
	}
	return securityVendors[strings.Join(strings.Fields(strings.ToLower(sig.Signer)), " ")]
}

// Prelim is the instant verdict before the (slower) signature check, assuming
// the binary is unsigned. Used to decide whether to freeze immediately.
func (c *Classifier) Prelim(image string, pid uint32, bait Bait) Verdict {
	return agentScope(c.decide(image, pid, bait, nil), image, pid, bait)
}

// Final is the verdict once the signature is known. (A coding agent's
// trust covers a read only as far as agentScope says.)
func (c *Classifier) Final(image string, pid uint32, bait Bait, sig provenance.Result) Verdict {
	return agentScope(c.decide(image, pid, bait, &sig), image, pid, bait)
}

func (c *Classifier) decide(image string, pid uint32, bait Bait, sig *provenance.Result) Verdict {
	name := toolName(strings.ToLower(filepath.Base(image)))
	valid := sig != nil && sig.Valid
	signer := ""
	if sig != nil {
		signer = sig.Signer
	}

	// On the blocklist ("Not mine"): before your rules, the built-in
	// exceptions and every "looks legitimate" pass below.
	if v, ok := c.Blocked(image, pid, sig); ok {
		// A normal program on high alert (an earlier "Not mine") that a
		// program nobody vouches for started: that program is still the
		// one at work, and the catch is about it; the high alert is said
		// after (test beta.19: findstr.exe on high alert headed a catch of
		// the updater that had it read the bait).
		if v.HighAlert && !v.NoStop {
			cc := *c
			cc.Blocklist = nil
			if w := cc.decide(image, pid, bait, sig); w.Tier == config.TierCritical && (w.Starter != nil || w.ExitedStarter != nil) {
				w.Reasons = append(append([]string(nil), w.Reasons...), v.Reasons...)
				return w
			}
		}
		return v
	}
	// From a folder the person marked untrusted: no rule, exception or
	// pass below applies (see untrusted.go).
	if m := c.UntrustedOf(image, pid); m != nil {
		return untrustedVerdict(m)
	}

	// Running as administrator because something went around the prompt
	// for it (see elevation_windows.go): a trick, whatever it is. Only a
	// rule made for tricks covers it (none from an alert), and the
	// built-in exceptions still hold (they're where only Windows' own
	// installer puts them).
	trick, tricked := c.byTrick(image, pid, sigNoteOf(sig))
	for _, r := range c.Ignore {
		if tricked && !r.Tricks {
			continue
		}
		if (r.CoversBait(bait.ID) || r.InFolders(bait.Path)) && c.ruleCovers(r, image, pid, signer, sig != nil) || c.scannerCovers(r, image, pid, bait, sig) {
			why := "matches your ignore rule"
			if r.Scanner {
				why = "you said this is your scanner"
			}
			if r.Note != "" {
				why += " (" + r.Note + ")"
			}
			return Verdict{Tier: config.TierInfo, Ignored: true, ByRule: true, ByScanner: r.Scanner, Reasons: []string{why}}
		}
	}
	if !tricked {
		if v, ok := c.timedMatch(image, pid, bait.ID, sig); ok {
			return v
		}
	}
	for _, p := range builtinIgnore {
		// (Matched by its admin-only path; then by Microsoft's signature,
		// unless that couldn't be checked for reasons that say nothing about
		// the file: a slow disk after an update, ABA too busy.)
		if Glob(c.Env.expand(p), image) && (sig == nil || sig.NotItsDoing() || (valid && osVendor(signer))) {
			return Verdict{Tier: config.TierInfo, Ignored: true, Builtin: true, Reasons: []string{"built-in: antivirus / search indexer"}}
		}
	}
	// Known malware, as the lookup after an earlier catch of the same file
	// said: never let go again (only your own rule covers it).
	if c.Known != nil && image != "" {
		if src, ok := c.Known(image); ok {
			return Verdict{Tier: config.TierCritical, Known: src, Reasons: []string{
				"the fingerprint lookup ABA made after it opened a bait says this file is known malware (" + src + ")", sigNoteOf(sig)}}
		}
	}
	if tricked {
		return trick
	}
	// Started by a program nobody vouches for that named another program
	// (Explorer, a terminal) as the parent, to look started by you: the
	// trick itself (Windows: see byFakedParent). Before the passes below,
	// which a faked start must never earn.
	if v, ok := c.byFakedParent(name, pid, sigNoteOf(sig)); ok {
		return v
	}

	loc := c.Env.locate(image, pid)
	if loc == locKernel {
		if image == "" && pid != 0 && pid != 4 {
			// A program of someone's whose file ABA couldn't name (it was
			// exiting): never the kernel's read, which is only the System
			// process's (test beta.19: certutil.exe got the network card).
			return Verdict{Tier: config.TierWarn, Reasons: []string{"read by a program that had already exited when ABA looked, so ABA couldn't see which one it was"}}
		}
		return Verdict{Tier: config.TierWarn, Reasons: []string{"read by the kernel: usually a remote read over a network share (SMB)"}}
	}

	if sig != nil && sig.NotItsDoing() && bait.OwnerSigner != "" && contains(bait.OwnerExes, name) && c.installedAt(image, bait.OwnerDirs) {
		// It may well be the genuine app reading its own decoy (right after
		// you sign in, on a slow disk), but its signature couldn't be
		// checked just then: not frozen for that, and the decoy is kept
		// (it's retired only for an app ABA has checked). A padded fake is
		// "too big", not slow: that isn't excused.
		return Verdict{Tier: config.TierWarn, Reasons: []string{
			name + " is where the genuine app installs and read that app's (decoy) data, but ABA couldn't check its signature just then: not frozen for that, and the decoy stays", sig.String()}}
	}
	if sig != nil && valid && bait.OwnerSigner != "" && contains(bait.OwnerExes, name) &&
		provenance.SignedBy(signer, bait.OwnerSigner) && c.installedAt(image, bait.OwnerDirs) {
		if bait.Unadopted {
			return Verdict{Tier: config.TierWarn, Host: true, Reasons: []string{
				name + " opened a fake profile that isn't one of its own: the browser only opens the profiles it knows, so this is something else going through its data (an add-on tool, or code running inside it)", sig.String()}}
		}
		// A warning, not a note: you should hear about a bait going away. Running
		// the genuine app is also the one way left to make ABA remove a decoy.
		return Verdict{Tier: config.TierWarn, DecoyOwner: true,
			Reasons: []string{"the genuine " + signer + " app read its own (decoy) data: it looks like you installed it, so this decoy is being retired. If you didn't install it, something is trying to switch that bait off"}}
	}

	// Credential files every SDK reads on startup (~/.aws): a validly signed
	// app doing that is normal. Unsigned programs, script hosts and runtimes
	// still trip it, which is what stealers are. (The engine takes this away
	// from a signed program that runs from where stealers come from, or
	// arrived this week: sdkpass.go.)
	if sig != nil && valid && bait.SharedSDK && !lolbins[name] && !runtimes[name] {
		return Verdict{Tier: config.TierInfo, Ignored: true,
			Reasons: []string{"signed program (" + signer + ") doing the standard SDK credential lookup"}}
	}

	return c.byDriveSwitch(c.byReader(c.byProgram(image, name, pid, loc, bait, sig), image, pid, bait, sig), image, pid)
}

// asksLauncher reports whether a lolbin (image) is judged by the program
// that started it first: every one but those that run code they're given
// (PowerShell, cmd, wscript, mshta, rundll32…: hosted.Host), whose payload
// is what's judged. Not !ScriptHost: on Windows that's every lolbin,
// findstr and certutil too, so the rule never ran there (the PC test's
// first run of the engine's Windows tests, 2026-12-10; winnames_test.go).
func asksLauncher(image string) bool { return !hosted.Host(image) }

// byProgram is the verdict for who the program is (decide's last rules),
// before what it touched is weighed (byReader).
func (c *Classifier) byProgram(image, name string, pid uint32, loc location, bait Bait, sig *provenance.Result) Verdict {
	valid := sig != nil && sig.Valid
	sigNote := sigNoteOf(sig)

	// Where the program's own file says too little about who is behind a
	// read, the operating system's rules judge first: on Linux a shell or a
	// tool like cat is judged by what started it (byOrigin, rules_<os>.go).
	if v, ok := c.byOrigin(image, name, pid, sig, sigNote); ok {
		if bait.ID == config.RealDataBait && v.Container != "" && v.Typed {
			// A toolbox's tool typed at its terminal is let off with a
			// warning for a bait, never with your real data (its file is
			// yours to change: toolbox_linux.go).
			return Verdict{Tier: config.TierCritical, Container: v.Container, Reasons: []string{
				name + " runs inside your " + v.Container + " container and read your real data: a program of a toolbox is let off as typed for a bait, never with what's really yours",
				"it's the container's own program, in your folder: no package on this system owns it"}}
		}
		return v
	}

	if lolbins[name] {
		// A tool that reads whatever file it's given (findstr, certutil),
		// started by a program nobody vouches for in your folders: that
		// program is the one at work (test beta.19: photo-sync.exe in
		// Downloads had findstr.exe read the bait; the card named
		// findstr). Its verdict names it (Verdict.Starter, ExitedStarter),
		// so it's what's frozen and named. A script host's own script is
		// judged as it was (Process.Hosted): see asksLauncher.
		if asksLauncher(image) {
			if v, ok := c.byLauncher(name, pid, bait, sigNote); ok && v.Tier == config.TierCritical && (v.Starter != nil || v.ExitedStarter != nil) {
				return v
			}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{name + " is a script host / built-in tool that malware commonly abuses", sigNote}}
	}
	if runtimes[name] {
		if valid {
			// The runtime is signed, but the program is the script it runs. One
			// sitting where downloads and double-clicked "games" land (a .jar on
			// the Desktop, a .py in Downloads) is what a stealer looks like.
			if c.CommandLine != nil {
				if script, where := DroppedScript(c.CommandLine(pid)); script != "" {
					return Verdict{Tier: config.TierCritical, Reasons: []string{
						name + " is running " + filepath.Base(script) + " from your " + where + ": typical of stealers disguised as games, cheats and tools", sigNote}}
				}
			}
			// Its script kept elsewhere (AppData, where npm and pip tools
			// live too): what started it may say more.
			if v, ok := c.byLauncher(name, pid, bait, sigNote); ok {
				return v
			}
			// Started by a scheduled task a stealer made (see byTask).
			if v, ok := c.byTask(image, name, pid, sigNote); ok {
				return v
			}
			// A copy carried in with its script, not installed (see
			// carried_windows.go).
			if v, ok := c.byCarried(image, name, pid, sig, sigNote); ok {
				return v
			}
			return Verdict{Tier: config.TierWarn, Reasons: []string{name + " is a scripting runtime: some script read the bait", sigNote}}
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{"unsigned scripting runtime " + name, sigNote}}
	}

	v := c.byLocation(image, name, pid, loc, sig, sigNote)
	if v.Tier != config.TierCritical {
		if tv, ok := c.byTask(image, name, pid, sigNote); ok {
			return tv
		}
		// Reading for a program nobody vouches for (see proxy_windows.go).
		if pv, ok := c.byProxy(v, image, name, pid, bait, sig, sigNote); ok {
			return pv
		}
		// A part of Windows opening an app's data it has no business
		// with (see nobusiness_windows.go).
		if nv, ok := c.byNoBusiness(v, image, name, pid, bait, sig, sigNote); ok {
			return nv
		}
	}
	return v
}

// Blocked is the verdict for image when it's on the blocklist (see
// config.BlockEntry): critical, never let through. An entry pinned to a
// file matches by its fingerprint, wherever the file is; one pinned to a
// path and publisher only once the signature is known (sig not nil), or
// at once when it names no publisher. A high alert narrowed to a script
// (BlockEntry.Script) applies only when pid runs for it (forScript).
func (c *Classifier) Blocked(image string, pid uint32, sig *provenance.Result) (Verdict, bool) {
	if image == "" || len(c.Blocklist) == 0 {
		return Verdict{}, false
	}
	hash := ""
	for _, b := range c.Blocklist {
		if !b.Active(timeNow()) {
			continue
		}
		switch {
		case b.SHA256 != "":
			if c.Hash == nil {
				continue
			}
			if hash == "" {
				hash = c.Hash(image)
			}
			if hash == "" || !strings.EqualFold(hash, b.SHA256) {
				continue
			}
		case b.Path != "":
			if !paths.Same(b.Path, image) {
				continue
			}
			if b.Signer != "" && (sig == nil || !sig.Valid || !strings.EqualFold(sig.Signer, b.Signer)) {
				continue
			}
		default:
			continue
		}
		if b.HighAlert() && b.Script != "" && !c.forScript(b, pid) {
			continue
		}
		v := Verdict{Tier: config.TierCritical, Blocked: true, HighAlert: b.HighAlert(), NoStop: b.Watch,
			Dispute: &DisputeMark{On: b.DisputeOn(), At: b.Since, Until: b.Until}}
		v.Reasons = []string{b.Reason()}
		if b.Watch {
			v.Reasons = append(v.Reasons, "it's part of "+platform.OSName()+" and is never frozen: ABA only tells you")
		}
		return v, true
	}
	return Verdict{}, false
}

// forScript: pid runs for the script a high alert was narrowed to (b.Script:
// grab.sh, whose cat or bash it is): the script's name or folder is in its
// command line or in that of something that started it, it or one of those
// runs from that folder, or one of those is a process of the catch (b.Chain:
// the bash that ran grab.sh). Where that can't be told (no process to look
// at, no way to look) it counts: the high alert errs on the hard side. A
// person's own cat, typed at a terminal, isn't: it's judged as usual.
func (c *Classifier) forScript(b config.BlockEntry, pid uint32) bool {
	if pid == 0 || c.Ancestors == nil || c.CommandLine == nil {
		return true
	}
	dir := filepath.Dir(b.Script)
	if dir == "." || dir == string(filepath.Separator) {
		dir = ""
	}
	mentions := func(cmd string) bool {
		return cmd != "" && (namesFile(cmd, filepath.Base(b.Script)) || dir != "" && containsPath(cmd, dir+string(filepath.Separator)))
	}
	if mentions(c.CommandLine(pid)) {
		return true
	}
	for _, a := range c.Ancestors(pid) {
		for _, ch := range b.Chain {
			if ch.PID != 0 && ch.PID == a.PID && ch.Start != 0 && ch.Start == a.CreateTime {
				return true
			}
		}
		if dir != "" && containsPath(a.Image, dir+string(filepath.Separator)) {
			return true
		}
		cmd := a.CmdLine
		if !a.Exited && cmd == "" {
			cmd = c.CommandLine(a.PID)
		}
		if mentions(cmd) {
			return true
		}
	}
	return false
}

// namesFile: cmd names a file called name (grab.sh, "C:\x\grab.ps1"): the
// name standing alone or after a folder, not inside a longer word.
func namesFile(cmd, name string) bool {
	if name == "" || name == "." {
		return false
	}
	fold := paths.FoldsCase()
	hay, needle := cmd, name
	if fold {
		hay, needle = strings.ToLower(cmd), strings.ToLower(name)
	}
	for i := 0; ; {
		j := strings.Index(hay[i:], needle)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(needle)
		if (start == 0 || strings.ContainsRune(" \t\"'/\\=", rune(hay[start-1]))) && (end == len(hay) || strings.ContainsRune(" \t\"';&|)", rune(hay[end]))) {
			return true
		}
		i = start + 1
	}
}

// containsPath: s has the path p in it (case-blind where file names are).
func containsPath(s, p string) bool {
	if paths.FoldsCase() {
		return strings.Contains(strings.ToLower(s), strings.ToLower(p))
	}
	return strings.Contains(s, p)
}

// timeNow is the clock the blocklist's high alerts end by (a variable for
// tests).
var timeNow = time.Now

// sigNoteOf is what a verdict says about the reader's signature.
func sigNoteOf(sig *provenance.Result) string {
	if sig == nil {
		return "signature not checked yet"
	}
	return sig.String()
}

func (c *Classifier) ruleMatches(r config.IgnoreRule, image string, pid uint32, baitID, signer string, sigKnown bool) bool {
	return r.CoversBait(baitID) && c.ruleCovers(r, image, pid, signer, sigKnown)
}

// ruleCovers is ruleMatches for the program alone, whichever bait.
func (c *Classifier) ruleCovers(r config.IgnoreRule, image string, pid uint32, signer string, sigKnown bool) bool {
	if r.Scanner {
		return false // (only ever through scannerCovers)
	}
	if r.Path == "" && r.Signer == "" && r.SHA256 == "" {
		return false
	}
	if r.Path != "" && !Glob(r.Path, image) {
		return false
	}
	if r.Signer != "" {
		if !sigKnown || !strings.Contains(strings.ToLower(signer), strings.ToLower(r.Signer)) {
			return false
		}
	}
	if r.SHA256 != "" {
		if c.Hash == nil {
			return false
		}
		h := c.Hash(image)
		if v := LiveView(pid, image); h == "" && v != "" {
			h = c.Hash(v) // (a toolbox program that has exited: the same file, through its shell)
		}
		if !strings.EqualFold(h, r.SHA256) {
			return false
		}
	}
	if r.CommandLine != "" {
		cl := ""
		if c.CommandLine != nil {
			cl = c.CommandLine(pid)
		}
		// A backup's tool that had finished before ABA could see its
		// command (Windows keeps none once it has ended): the same tool,
		// started by the very script you said was yours (that exact file,
		// checked below), over the same folders. The script's commands are
		// the ones you trusted. Only then; any other rule needs the command.
		if cl == "" && pid != 0 && pid == c.Exited {
			if !c.unseenCovered(r, pid, image) {
				return false
			}
		} else if !c.sameCommand(r, cl) {
			return false
		}
	}
	if r.HostsKnown && (SettingsBackup(r, image) || (r.CommandLine != "" && pid != 0 && pid == c.Exited && c.commandOf(pid) == "")) {
		// What its command doesn't say: where it sends (rclone, restic:
		// in their own settings), or the whole command (it had finished).
		// A run that connects somewhere the one you allowed didn't isn't
		// this backup (see config.IgnoreRule.Hosts).
		if c.SentHosts == nil {
			return false
		}
		hosts, known := c.SentHosts(pid)
		if !known || r.SentElsewhere(hosts) != "" {
			return false
		}
	}
	if r.Starter != "" {
		// A backup: the same command, started by the same thing (see
		// config.IgnoreRule.Starter).
		if c.StarterOf == nil {
			return false
		}
		st := c.StarterOf(pid, image)
		if st == "" || !paths.Same(st, r.Starter) {
			return false
		}
		if r.StarterSHA256 != "" && (c.Hash == nil || !strings.EqualFold(c.Hash(st), r.StarterSHA256)) {
			return false
		}
		if r.CommandLine == "" && !c.startedSameWay(r, pid, image) {
			// (A backup remembered without the tool's own command: its
			// script, started exactly that way, is all that's pinned.)
			return false
		}
	}
	if (r.CommandLine != "" || r.Dir != "") && !c.sameStart(r, pid) {
		return false
	}
	if r.ScriptSHA256 != "" && !c.scriptSame(r, pid, image) {
		return false // (an edited script is a new one: scriptpin.go)
	}
	return c.skipDestination || c.destMiss(r, pid) == nil
}

// unseenCovered: a backup's tool that had finished before ABA could see
// its command (Windows keeps none once it has ended) is the backup you said
// was yours when it's the same tool, started by the very script you said
// was yours (that exact file, StarterSHA256, checked in ruleCovers), started
// the same way (StarterCommand: a script that takes where to copy as an
// argument is the same file doing something else), over the same folders.
// The script's commands are the ones you trusted. Never when how it was
// started wasn't seen, then or now.
func (c *Classifier) unseenCovered(r config.IgnoreRule, pid uint32, image string) bool {
	return r.StarterSHA256 != "" && c.startedSameWay(r, pid, image)
}

// sameCommand: cl is the command r remembers. For a backup you said was
// yours (a rule with its starter), one of the same shape, its archive or
// dated folder named anew (backupshape.go); any other rule, exactly.
func (c *Classifier) sameCommand(r config.IgnoreRule, cl string) bool {
	if r.Starter != "" && BackupRuleTool(r) {
		return SameBackupCommand(r.CommandLine, cl, r.Folders)
	}
	return SameCommandLine(cl, r.CommandLine)
}

// (The rest of the run "It's mine" was said about is the engine's, as for
// every answer: see its answered.go. config.IgnoreRule.Run is no longer read.)

// startedSameWay: the starter of the tool pid was started the way the rule
// remembers (never when either isn't known).
func (c *Classifier) startedSameWay(r config.IgnoreRule, pid uint32, image string) bool {
	return r.StarterCommand != "" && c.StarterCmdOf != nil && SameCommandLine(c.StarterCmdOf(pid, image), r.StarterCommand)
}

func (c *Classifier) commandOf(pid uint32) string {
	if c.CommandLine == nil {
		return ""
	}
	return c.CommandLine(pid)
}

// SettingsTool reports whether name is a backup tool that keeps where it
// sends in its own settings, not its command (rclone, restic, borg,
// duplicity): the same command can send somewhere else.
func SettingsTool(name string) bool {
	return settingsTools[toolName(strings.ToLower(filepath.Base(name)))]
}

var settingsTools = set("rclone", "restic", "borg", "duplicity", "rclone.exe", "restic.exe", "borg.exe", "duplicity.exe")

// BackupMiss is how a copy tool's run differs from a backup you said was
// yours that it would otherwise be (nil when there's none): its script
// has changed since, its command differs (a new option, another place,
// another folder: CommandDiff), it was started another way or ABA
// couldn't see how, or it connected somewhere new. The alert says it
// (Verdict.NotBackup; Words in English).
func (c *Classifier) BackupMiss(image string, pid uint32, bait Bait, signer string, sigKnown bool) *BackupDiff {
	original := c
	looseView := *c
	looseView.skipDestination = true
	c = &looseView
	if st := c.StarterChanged(image, pid, bait, signer, sigKnown); st != "" {
		return &BackupDiff{Kind: "script", What: filepath.Base(st)}
	}
	// (Its command: whichever bait, since a new folder it copies has baits
	// the rule never saw.)
	if cl := c.commandOf(pid); cl != "" {
		for _, r := range c.Ignore {
			if r.Starter == "" || r.CommandLine == "" || !BackupRuleTool(r) || c.sameCommand(r, cl) {
				continue
			}
			loose := r
			loose.HostsKnown, loose.CommandLine, loose.Folders = false, cl, nil
			if c.ruleCovers(loose, image, pid, signer, sigKnown) {
				if d := CommandDiff(r.CommandLine, cl, r.Folders); d != nil {
					return d
				}
			}
		}
	}
	for _, r := range c.Ignore {
		if (r.Starter == "" && !r.HostsKnown && r.Dest == nil && !BackupRuleTool(r)) || !(r.CoversBait(bait.ID) || r.InFolders(bait.Path)) {
			continue
		}
		loose := r
		loose.HostsKnown = false
		unseen := r.CommandLine != "" && pid != 0 && pid == c.Exited && c.commandOf(pid) == ""
		if unseen {
			loose.StarterCommand = ""
			if loose.StarterSHA256 == "" || !c.ruleCoversLoose(loose, image, pid, signer, sigKnown) {
				continue
			}
			if !c.unseenCovered(r, pid, image) {
				if c.startedOtherWay(r, pid, image) {
					return &BackupDiff{Kind: "started"}
				}
				return &BackupDiff{Kind: "unseen", What: filepath.Base(image)}
			}
		} else if !c.ruleCovers(loose, image, pid, signer, sigKnown) {
			if r.CommandLine == "" && r.StarterSHA256 != "" && c.ruleCoversLoose(loose, image, pid, signer, sigKnown) {
				if c.startedOtherWay(r, pid, image) {
					return &BackupDiff{Kind: "started"}
				}
				return &BackupDiff{Kind: "unknownWay", What: filepath.Base(r.Starter)}
			}
			continue
		}
		if d := original.destMiss(r, pid); d != nil {
			return d
		}
		if r.HostsKnown && (unseen || SettingsBackup(r, image)) {
			if c.SentHosts == nil {
				return &BackupDiff{Kind: "destUnseen"}
			}
			hosts, known := c.SentHosts(pid)
			if !known {
				return &BackupDiff{Kind: "destUnseen"}
			}
			if h := r.SentElsewhere(hosts); h != "" {
				return &BackupDiff{Kind: "connected", What: h}
			}
		}
	}
	return nil
}

// startedOtherWay: ABA saw how the starter of the tool pid was started,
// and it isn't how the rule remembers (never when either isn't known).
func (c *Classifier) startedOtherWay(r config.IgnoreRule, pid uint32, image string) bool {
	if r.StarterCommand == "" || c.StarterCmdOf == nil {
		return false
	}
	now := c.StarterCmdOf(pid, image)
	return now != "" && !SameCommandLine(now, r.StarterCommand)
}

// ruleCoversLoose is ruleCovers with a finished tool's unseen command taken
// as covered whenever the starter's file matches (for BackupMiss to tell
// why it isn't).
func (c *Classifier) ruleCoversLoose(r config.IgnoreRule, image string, pid uint32, signer string, sigKnown bool) bool {
	v := *c
	v.StarterCmdOf = func(uint32, string) string { return "x" }
	r.StarterCommand = "x"
	return v.ruleCovers(r, image, pid, signer, sigKnown)
}

// StarterChanged is the starter of a backup you said was yours (a rule
// with Starter) when everything about this read matches that rule but the
// starter's file, which has changed since: "" when there's none. The read
// isn't covered (a changed script is a new one); the alert says why.
func (c *Classifier) StarterChanged(image string, pid uint32, bait Bait, signer string, sigKnown bool) string {
	if c.StarterOf == nil || c.Hash == nil {
		return ""
	}
	for _, r := range c.Ignore {
		if r.Starter == "" || r.StarterSHA256 == "" || !(r.CoversBait(bait.ID) || r.InFolders(bait.Path)) {
			continue
		}
		loose := r
		loose.StarterSHA256 = ""
		if !c.ruleCovers(loose, image, pid, signer, sigKnown) {
			continue
		}
		if st := c.StarterOf(pid, image); st != "" && !strings.EqualFold(c.Hash(st), r.StarterSHA256) {
			return st
		}
	}
	return ""
}

// OwnerCandidate reports whether image could be the genuine app the bait
// imitates, going by its name and folder alone (its signature not checked
// yet): what Prelim can't tell from a copy dropped elsewhere.
func (c *Classifier) OwnerCandidate(image string, bait Bait) bool {
	return image != "" && contains(bait.OwnerExes, strings.ToLower(filepath.Base(image))) && c.installedAt(image, bait.OwnerDirs)
}

// installedAt reports whether image sits where the genuine app installs:
// under one of dirs, or anywhere in Program Files.
func (c *Classifier) installedAt(image string, dirs []string) bool {
	if len(dirs) == 0 || c.Env.locate(image, 1) == locProgramFiles {
		return true
	}
	for _, d := range dirs {
		if paths.Under(image, d) {
			return true
		}
	}
	return false
}

// UserWritable reports whether image lives outside the folders only
// administrators can write to (Windows, Program Files).
func (c *Classifier) UserWritable(image string) bool {
	return c.Env.locate(image, 1) == locUserWritable
}

// SameCommandLine compares command lines, ignoring outer spaces, and case
// where the operating system's file names do (on Linux a command naming
// /home/u/Notes isn't the one naming /home/u/notes).
func SameCommandLine(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" {
		return false
	}
	if paths.FoldsCase() {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}

func shortDir(image string) string { return filepath.Dir(image) }

// TrapRule is the verdict of an ignore rule for the trap baitID (one
// that isn't a file: the hidden-desktop watch) that covers image (pid; 0:
// it has exited), if one does: the program was trusted from an alert.
func (c *Classifier) TrapRule(baitID, image string, pid uint32, sig provenance.Result) (Verdict, bool) {
	for _, r := range c.Ignore {
		if c.ruleMatches(r, image, pid, baitID, sig.Signer, sig.Valid || sig.Signed) {
			why := "matches your ignore rule"
			if r.Note != "" {
				why += " (" + r.Note + ")"
			}
			return Verdict{Tier: config.TierInfo, Ignored: true, ByRule: true, Reasons: []string{why}}, true
		}
	}
	return c.timedMatch(image, pid, baitID, &sig)
}

// UnseenStarter is a reader's starter that quit before ABA could see which
// program it was: the reader's name, and the short name the starter gave
// itself ("" if none), a hint only.
type UnseenStarter struct {
	Reader string `json:"reader"`
	Comm   string `json:"comm,omitempty"`
}
