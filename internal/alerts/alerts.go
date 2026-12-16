// Package alerts defines detections and stores them as JSON files in the data dir.
package alerts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/reputation"
)

// Kinds of alert.
const (
	KindRead          = "read"            // a bait was read
	KindDelete        = "delete"          // a bait was deleted or renamed
	KindWrite         = "write"           // a bait was opened to be changed (overwritten), not read
	KindBaitMissing   = "bait-missing"    // a bait vanished without a delete event
	KindAuditRemoved  = "audit-removed"   // a bait's audit rule was stripped
	KindWatchBusy     = "fast-watch-busy" // sustained file activity paused the fast watch
	KindAuditDisabled = "audit-disabled"  // file auditing was switched off system-wide
	KindDecoyRetired  = "decoy-retired"   // the real app got installed; decoy removed
	KindTamper        = "tamper"          // something tried to switch part of ABA off
	KindTest          = "test"
	KindClipper       = "clipper"        // a program swapped the wallet address ABA put on the clipboard
	KindAddressSwap   = "clipboard-swap" // a restoration notice, never proof of a program
	KindPoolClient    = "miner"          // a program logged in to mine at a decoy pool
	// KindPassword: a window asking for your password that isn't the
	// system's, or a stealer checking or using the password (macOS).
	KindPassword = "password"
	// KindDefender: a program blinded Defender (an exclusion, its protection
	// off) or a browser's own protection (App-Bound Encryption off, a file
	// in its install folder): security settings.
	KindDefender = "defender"
	// KindElevate: a program went around the administrator prompt, at one
	// of the admin prompt traps (Windows).
	KindElevate = "elevate"
	KindDesktop = "desktop"
	// KindRepair: Clean up Windows put back what the person chose after
	// Windows (an update, mostly) undid it: a quiet line in History
	// (system settings).
	KindRepair = "cleanup"
	// KindBlockedLaunch: a program the person said "Not mine" to started again
	// and was ended at once: a quiet line in History,
	// one per program per day, however often it tried.
	KindBlockedLaunch = "never-run"
	// KindPrivacy: a privacy alert: an app turned the
	// camera or microphone on, a remote-control tool connected, the network
	// settings changed. Never a catch: nothing is frozen (Privacy says what).
	KindPrivacy = "privacy"
	// KindOnline: a program from a folder the person marked untrusted (or
	// something it started) tried to go online while that folder's
	// internet is blocked: frozen (package untrusted).
	KindOnline   = "online"
	KindDNSBlock = "netshield" // an attributed malware-list block
	// KindAutostart: a program from an untrusted folder added something
	// that starts by itself: frozen, and the entry switched off.
	KindAutostart = "autostart"
	// KindOffline: ABA keeps a program from an untrusted folder offline: a
	// quiet notice, once per program (never a catch: nothing is frozen).
	KindOffline = "offline"
)

// Offline is what an offline notice is about.
type Offline struct {
	Program string `json:"program"` // the program's file
	Folder  string `json:"folder"`  // the folder marked untrusted
	// Up front: its internet is blocked before it sends anything (a
	// filter on its file on Windows, its control group on Linux). Else
	// (macOS, a system tool it started on Windows) it's frozen at its
	// first try.
	UpFront bool `json:"upFront,omitempty"`
}

// Startup is what an untrusted program added that starts by itself
// (KindAutostart): the Startup screen's entry, to switch on again or
// remove from the catch.
type Startup struct {
	ID      string `json:"id"`                // startup entry.ID
	Kind    string `json:"kind,omitempty"`    // startup entry.Kind
	Name    string `json:"name"`              // what it's called
	Where   string `json:"where,omitempty"`   // where it's written (a Run key, a folder, a plist)
	Command string `json:"command,omitempty"` // what it would run
	Off     bool   `json:"off,omitempty"`     // ABA switched it off
}

// Privacy is what a privacy alert is about.
type Privacy struct {
	What   string `json:"what"`             // camera, mic, remote, rdp, proxy, dns, hosts, cert, vpn, cut (event kind)
	App    string `json:"app,omitempty"`    // the program, in plain words
	Detail string `json:"detail,omitempty"` // what's new: the address it's connected from, the proxy, the certificate's name
}

const StatusNoted = "noted"

type Mine struct {
	Pool   string `json:"pool,omitempty"`
	Wallet string `json:"wallet,omitempty"`
	Agent  string `json:"agent,omitempty"`
}

// Lines are the miner's details, one fact per line.
func (m *Mine) Lines() []string {
	if m == nil {
		return nil
	}
	var out []string
	if m.Wallet != "" {
		out = append(out, "Wallet it mines for: "+m.Wallet)
	}
	if m.Agent != "" {
		out = append(out, "Miner: "+m.Agent)
	}
	return out
}

type BaitHit struct {
	AccountID string    `json:"accountId,omitempty"` // Opaque, stable ID of the protected owner, independent of the reader.
	Account   string    `json:"account,omitempty"`   // Display name when the hit was recorded.
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Access    string    `json:"access"` // read | delete | write | swap | mine
	Time      time.Time `json:"time"`
}

type Process struct {
	PID         uint32 `json:"pid"`
	Image       string `json:"image"`
	CommandLine string `json:"commandLine,omitempty"`
	Dir         string `json:"dir,omitempty"` // the folder it ran in, where the system shows that
	// Starter is what started a copy or archive tool (robocopy, tar, rsync):
	// the script behind it, or the program that started it (the system's
	// scheduler for a timer or task), and StarterSHA256 that file's
	// fingerprint (for a script, or a program nobody vouches for). What
	// "It's mine" remembers the backup by (trust.Rule). "" when not known.
	Starter       string `json:"starter,omitempty"`
	StarterSHA256 string `json:"starterSha256,omitempty"`
	// StarterCommandLine: the starter's own command line, as started ("":
	// not seen). SentTo: where this run of a copy tool connected, as ABA's
	// network record saw it (SentKnown: the record could say). Both for
	// "It's mine" on a backup (trust.Rule).
	StarterCommandLine string             `json:"starterCommandLine,omitempty"`
	SentTo             []string           `json:"sentTo,omitempty"`
	SentKnown          bool               `json:"sentKnown,omitempty"`
	Dest               *config.BackupDest `json:"dest,omitempty"`
	User               string             `json:"user,omitempty"`
	SHA256             string             `json:"sha256,omitempty"`
	Signature          provenance.Result  `json:"signature"`
	// CreateTime is when the process started, as the system keeps it
	// (procinfo.CreateTime): with PID, it tells this process from a later
	// one that got the same PID. 0: not known (an alert from before it was
	// kept, or the program had exited).
	CreateTime int64 `json:"createTime,omitempty"`
	// TooBig: its file was too big for its signature to be checked before
	// the alert (Signature may show it checked afterwards). Every run is
	// judged that way, so it can't be trusted for good: only let go once.
	TooBig      bool              `json:"tooBig,omitempty"`
	Parents     []procinfo.Parent `json:"parents,omitempty"`
	Connections []procinfo.Conn   `json:"connections,omitempty"`
	TreePIDs    []uint32          `json:"treePids,omitempty"`
	Exited      bool              `json:"exited,omitempty"`
	// Opener is the program that really opened the bait, which had exited
	// before ABA heard of it: this one started it and was caught in its
	// place (detect.Access.Opener). Also the tool (cat, Git's cat, a
	// runtime) a program had open the bait for it when both had exited
	// and the verdict was about that program, found in ABA's record of
	// process starts (then PID is 0 and Exited set: see the engine's
	// exitedstarter.go). Shown only; nothing is ever done to it.
	// "" when it opened the bait itself.
	Opener string `json:"opener,omitempty"`
	// OpenerFrozen: that tool was still running, held frozen with the
	// program that had it open the bait (the engine's exitedstarter.go).
	OpenerFrozen bool `json:"openerFrozen,omitempty"`
	// For one that had exited (Exited): other running copies of its file
	// ABA froze for this alert (CopiesFrozen), and the ones still running
	// it didn't (LeftRunning: your protection level doesn't freeze, or one
	// ran as an administrator). LeftChecked: ABA looked for them, so none
	// of either means nothing of it was left running; unset, it can't say.
	CopiesFrozen int  `json:"copiesFrozen,omitempty"`
	LeftRunning  int  `json:"leftRunning,omitempty"`
	LeftChecked  bool `json:"leftChecked,omitempty"`
	// Origin is where it was downloaded from, as the browser marked the file
	// (or the script it ran, or what started it). The program could have
	// written that mark itself: it's a lead, not proof.
	Origin *origin.Origin `json:"origin,omitempty"`
	// Arrival is how its file (or the script it ran) got onto this
	// computer, as far as the computer can say (package origin's Trace):
	// filled in once the alert is out.
	Arrival *origin.Arrival `json:"arrival,omitempty"`
	// Hosted is what a host program (Windows: rundll32, regsvr32, mshta, a
	// script host, PowerShell, a script runtime; macOS and Linux: a shell,
	// an interpreter, osascript, a clipboard watcher such as wl-paste
	// --watch) was told to run: the DLL, script or code that was really at
	// work. Its own file is the system's and says nothing.
	Hosted *Hosted `json:"hosted,omitempty"`
	// Modules are the add-ons (DLLs) loaded in it that aren't the system's
	// own (outside the Windows folder, and not signed by Microsoft), listed
	// while it was frozen: unsigned ones first, at most MaxModules.
	// ModulesMore counts the ones left out.
	Modules     []Module `json:"modules,omitempty"`
	ModulesMore int      `json:"modulesMore,omitempty"`
	// ModulesIncomplete: ABA couldn't finish listing what it had loaded
	// (it ran out of time, or there was too much): the list isn't all.
	ModulesIncomplete bool `json:"modulesIncomplete,omitempty"`
	// Entered is the command, entered by hand, that its chain started
	// from (see package pasted): nil unless that's known for sure.
	Entered *Entered `json:"entered,omitempty"`
	// PathShadows (Linux): the programs folders of the person's own on the
	// reader's PATH put before system programs of the same name, as they
	// were at this run (config.IgnoreRule.PathPins). "It's mine" keeps them.
	PathShadows []config.PathPin `json:"pathShadows,omitempty"`
}

// Entered is a command someone entered by hand that started what was
// caught: in Windows' Run box or File Explorer's address bar (as that box's
// history holds it), or, on macOS and Linux, a one-line download-and-run
// command a terminal's shell started (its live command line). The paste
// scam's way in. Neither says typed or pasted: ABA can't tell.
type Entered struct {
	Where   string `json:"where"` // pasted.RunBox, pasted.AddressBar, pasted.Terminal
	Command string `json:"command"`
}

// MaxModules is how many loaded add-ons an alert lists.
const MaxModules = 20

// Hosted is the payload of a host program (see package hosted).
type Hosted struct {
	Kind  string `json:"kind"`            // one of the hosted.Kind* values: dll, cpl, script, file, code, url, com
	Path  string `json:"path,omitempty"`  // the file as Windows would find it, or the URL (kind url)
	Entry string `json:"entry,omitempty"` // the function rundll32 called ("Start", "#1")
	Via   string `json:"via,omitempty"`   // the Windows DLL that ran or opened it ("shell32.dll,Control_RunDLL")
	Code  string `json:"code,omitempty"`  // code written into its command line (kind code), shortened
	CLSID string `json:"clsid,omitempty"` // the COM object (kind com)
	// Remote: on another computer, or not a plain path on a drive: ABA
	// didn't look at it. Missing: not where Windows would look.
	Remote  bool `json:"remote,omitempty"`
	Missing bool `json:"missing,omitempty"`
	// Bait: it's one of ABA's baits (its ID, matched by file, not by name):
	// not read or checked.
	Bait string `json:"bait,omitempty"`
	// Skip says, in words, why ABA didn't look at the file though it's on
	// this computer ("it's reached through a link", "another program is
	// holding it"); "" when it did, or hasn't yet.
	Skip string `json:"skip,omitempty"`
	// LinkedBefore is a folder Windows searches before the one the file
	// was found in, that's a link ABA didn't follow: the file Windows ran
	// may be one there instead (LinkedBeforeWord).
	LinkedBefore string `json:"linkedBefore,omitempty"`
	// Unchecked: worked out from the command line only (the alert went out
	// before ABA looked for the file; it fills the rest in afterwards).
	Unchecked bool               `json:"unchecked,omitempty"`
	SHA256    string             `json:"sha256,omitempty"`
	Signature *provenance.Result `json:"signature,omitempty"` // nil: not checked
	Origin    *origin.Origin     `json:"origin,omitempty"`
	// Cwd and UserSID are what the program ran in and as, for looking for
	// the file once the alert is out (kept in memory only).
	Cwd     string `json:"-"`
	UserSID string `json:"-"`
	// By is the program that ran the script, when the program caught is a
	// tool the script started (bash ran grab.sh, which ran cat; cmd ran
	// grab.bat, which ran xcopy): its file, process ID and start time. ""
	// when the program caught ran the script itself.
	By      string `json:"by,omitempty"`
	ByPID   uint32 `json:"byPid,omitempty"`
	ByStart int64  `json:"byStart,omitempty"`
	ByCmd   string `json:"-"` // its command line, for looking for the script (Windows)
}

// File reports whether h names a file on this computer that ABA looked at.
func (h *Hosted) File() bool {
	return h != nil && h.Path != "" && !h.Remote && !h.Missing && !h.Unchecked && h.Skip == "" && h.Bait == "" && h.Kind != "url" && h.Kind != "code"
}

// Module is one add-on (DLL) loaded in a caught program, named by Windows
// itself (the file mapped into its memory, not the program's own list).
type Module struct {
	Path      string            `json:"path"`
	Skip      string            `json:"skip,omitempty"` // why ABA didn't look at it (see Hosted.Skip)
	SHA256    string            `json:"sha256,omitempty"`
	Signature provenance.Result `json:"signature"`
}

type ActionResult struct {
	Action config.Action `json:"action"`
	OK     bool          `json:"ok"`
	Detail string        `json:"detail,omitempty"`
	Time   time.Time     `json:"time"`
}

type Alert struct {
	ID         string           `json:"id"`
	Time       time.Time        `json:"time"`
	Kind       string           `json:"kind"`
	Tier       config.Tier      `json:"tier"`
	Title      string           `json:"title"`
	Summary    string           `json:"summary,omitempty"`
	Test       bool             `json:"test,omitempty"`
	Baits      []BaitHit        `json:"baits,omitempty"`
	Process    *Process         `json:"process,omitempty"`
	Verdict    classify.Verdict `json:"verdict"`
	Actions    []ActionResult   `json:"actions,omitempty"`
	LatencyMS  int64            `json:"latencyMs,omitempty"`  // event logged -> first response
	DeliveryMS int64            `json:"deliveryMs,omitempty"` // event logged -> ABA received it
	Instant    bool             `json:"instant,omitempty"`    // caught the moment it opened the bait (instant freeze), not via the event log
	Status     string           `json:"status"`               // open | resolved
	Note       string           `json:"note,omitempty"`
	// Findings is what ABA found out about the caught program while it was
	// frozen: what real things it had opened, what it staged, where it was
	// sending. Filled in a moment after the alert went out.
	Findings *Findings `json:"autopsy,omitempty"`
	Mine     *Mine     `json:"mine,omitempty"`
	// AddressSwap links only a restoration and its own follow-up bait.
	AddressSwap *AddressSwap `json:"clipboardSwap,omitempty"`
	// Undone: when the files it changed were restored.
	Undone time.Time `json:"undone,omitzero"`

	// Ticks are the steps of "Do these now" (the background check's steps, or the
	// checklist) the person ticked off, by StepKey. Only the CLI writes them
	// (`aba alerts done`), never the service (see Merge).
	Ticks []string `json:"ticks,omitempty"`
	// Retain the action history and cached file reputation when saving an alert.
	AddressHistory json.RawMessage     `json:"takedowns,omitempty"`
	Reputation     []reputation.Result `json:"reputation,omitempty"`
	// Dispute is what "Not mine" did, step by step, and what of it was
	// undone. Only the CLI writes it.
	Dispute *Dispute `json:"notMine,omitempty"`
	// Privacy: what a privacy alert (KindPrivacy) is about.
	Privacy *Privacy `json:"privacy,omitempty"`
	// Offline: a KindOffline notice's program and folder.
	Offline *Offline `json:"offline,omitempty"`
	// Share: a bait the file server had open for a client no catch covers
	// (another computer, or a program here no guard caught): whose it was.
	Share *Share `json:"share,omitempty"`
	// Startup: what a KindAutostart catch's program added that starts by
	// itself.
	Startup *Startup `json:"startup,omitempty"`
	// Detached is what the caught program had started that ran on without
	// it (its parent exited, a double fork, setsid, nohup, start), found in
	// ABA's record of process starts: frozen with it, or left running.
	Detached *Detached `json:"detached,omitempty"`
	// TypedWindow is the shell window it was started from, which someone
	// opened and typed the command into: not part of it, so left running
	// (see classify's TypedWindow). Nil when it wasn't started that way.
	TypedWindow *TypedWindow `json:"typedWindow,omitempty"`
	// Returns: each time it came back after the catch (another start of its
	// file or of a copy of it, by what it set up to start it again), oldest
	// first, at most MaxReturns; ReturnsMore counts the rest. ReturnToast:
	// the one quiet notification about it was shown. Written only through
	// Update (the service's own saves keep the file's: see Merge).
	Returns     []Return `json:"returns,omitempty"`
	ReturnsMore int      `json:"returnsMore,omitempty"`
	ReturnToast bool     `json:"returnToast,omitempty"`

	// StillRunning (KindBlockedLaunch): what the blocklist ended was already
	// running when "Not mine" was said, never a new start.
	StillRunning bool `json:"stillRunning,omitempty"`
}

// TypedWindow is a shell window a caught program was typed into and
// started from, left running.
type TypedWindow struct {
	Shell string `json:"shell"`           // its program's file name: cmd.exe, powershell.exe, zsh
	Where string `json:"where,omitempty"` // what ABA saw: "cmd.exe in WindowsTerminal.exe"
	PID   uint32 `json:"pid,omitempty"`
}

// StartItem is an entry of the Startup list (startup entry): ID is what
// the Startup screen switches off.
type StartItem struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // "task", "signin", "service"…
	Name string `json:"name"`
	Path string `json:"path"` // its program file (a script host's, maybe)
	// Runs is the file of it that it runs: the program itself, or a copy it
	// left (Copy).
	Runs string `json:"runs"`
	Copy bool   `json:"copy,omitempty"`
}

// Findings.StartsLook.
const (
	StartsPending = "pending"
	StartsDone    = "done"
)

// Return is one time a caught program came back.
type Return struct {
	At    time.Time `json:"at"`
	Image string    `json:"image"` // the file that started
	// ByKind and ByName: what started it, when ABA knows (an entry of the
	// Startup list that runs that file: "task", "Updater").
	ByKind string `json:"byKind,omitempty"`
	ByName string `json:"byName,omitempty"`
	// Did: ReturnFrozen (the catch was still open) or ReturnEnded (you had
	// ended it or said "Not mine"), AfterMS after it started; ReturnExited
	// (it quit by itself first); "" with Err when ABA couldn't stop it.
	Did     string `json:"did"`
	AfterMS int64  `json:"afterMs"`
	Err     string `json:"err,omitempty"`
	// Sent: whether anything left before that (SentSome, SentNothing,
	// SentUnknown, the same strict rule as the catch's), to SentTo.
	Sent      string `json:"sent,omitempty"`
	SentTo    string `json:"sentTo,omitempty"`
	SentBytes int64  `json:"sentBytes,omitempty"`
	// StartedEnded and StartedLeft: what it had started that still ran
	// when it was ended or had quit (the process tree): ended with it,
	// or left running (a signed program of its own, yours to close). Their
	// files, at most MaxStarted each.
	StartedEnded []string `json:"startedEnded,omitempty"`
	StartedLeft  []string `json:"startedLeft,omitempty"`
}

// MaxStarted is how many of what a returned program started are named.
const MaxStarted = 10

// What ABA did when it came back.
const (
	ReturnFrozen = "frozen"
	ReturnEnded  = "ended"
	// ReturnExited: it ended by itself before ABA could look (a copy that
	// runs a moment and quits); never told on its own.
	ReturnExited = "exited"
)

// MaxReturns is how many returns an alert lists.
const MaxReturns = 20

// AddReturn notes r on a, and says whether to tell the person: once per
// catch, and never once it's answered ("Kill it", "Not mine": it's ended
// quietly from then on). Ten restarts in a minute are one notification and
// one list.
func (a *Alert) AddReturn(r Return) (tell bool) {
	if len(a.Returns) < MaxReturns {
		a.Returns = append(a.Returns, r)
	} else {
		a.ReturnsMore++
	}
	if a.ReturnToast || a.Status == "resolved" || r.Did == ReturnEnded || r.Did == ReturnExited {
		return false
	}
	a.ReturnToast = true
	return true
}

// Detached is what a caught program started that was no longer in its tree.
type Detached struct {
	// Frozen were frozen with it (and are let go and ended with it).
	Frozen []DetachedProc `json:"frozen,omitempty"`
	// Left are signed programs installed on this computer it started (a
	// browser, an editor): left running, named so you can close them.
	Left []DetachedProc `json:"left,omitempty"`
	// Unconfirmed are running programs ABA's record of process starts
	// says it started, that the system's own process events don't confirm
	// (Windows): named only, nothing is done to them.
	Unconfirmed []DetachedProc `json:"unconfirmed,omitempty"`
	// Unchecked: the system's own process events weren't being read at the
	// catch (Windows), so what it had started couldn't be checked at all:
	// Unconfirmed are named for that reason.
	Unchecked bool `json:"unchecked,omitempty"`
	// More: at least this many more it started would have been frozen but
	// still run: over the limit per catch (or the record's list was cut
	// short). Said on the catch, so they're never left out quietly.
	More int `json:"more,omitempty"`
}

// DetachedProc is one of those processes.
type DetachedProc struct {
	PID   uint32    `json:"pid"`
	Image string    `json:"image"`
	Start time.Time `json:"start,omitzero"`
}

// Dispute is the record of "Not mine" on an alert.
type Dispute struct {
	Time time.Time `json:"time"`
	// Normal: the program is a normal one (signed by its publisher,
	// installed properly): something ran inside it. It's on high alert for
	// a while instead of being blocked and quarantined.
	Normal bool `json:"normal,omitempty"`
	// Until: when its high alert ends (Normal).
	Until time.Time     `json:"until,omitzero"`
	Steps []DisputeStep `json:"steps"`
	// Advice: what to check, in plain words (a normal program).
	Advice []string `json:"advice,omitempty"`
	// Undone: everything that could be undone was (Undo all, or "It's
	// mine" said afterwards).
	Undone time.Time `json:"undone,omitzero"`
}

// Steps of "Not mine".
const (
	StepStop      = "stop" // stopped the running program (not undoable)
	StepSummary   = "report"
	StepBlock     = "block"      // put it on the blocklist
	StepHighAlert = "high-alert" // put a normal program on high alert
	StepRules     = "rules"      // took away "it's mine" rules that covered it
	StepRepair    = "cleanup"    // confirmed copies and startup entries
	StepIsolate   = "quarantine" // moved its file into quarantine
	StepInternet  = "internet"   // cut it off the internet
	// StepLetGo: let go of what was frozen above it, in the chain that
	// started it (never ended: Programs names them), and the script file a
	// host up there was running (Path, File), offered for the quarantine
	// (IsolationID once it's there: undoing puts it back).
	StepLetGo = "let-go"
)

// Step states.
const (
	StepDone    = "done"
	StepFailed  = "failed"
	StepSkipped = "skipped" // nothing to do, or not done on purpose (Words says why)
	StepUndone  = "undone"
	StepDeleted = "deleted" // quarantine: the file was deleted for good (nothing to undo any more)
)

// RepairTarget is display evidence only. An unverified row has no
// authority to move or restore anything, even after an interrupted review.
type RepairTarget struct {
	Kind  string `json:"kind"`
	Name  string `json:"name,omitempty"`
	Where string `json:"where,omitempty"`
	Path  string `json:"path"`
}

// RepairItem holds an individual undo receipt, only after the change succeeded.
type RepairItem struct {
	Kind        string    `json:"kind,omitempty"`
	Name        string    `json:"name,omitempty"`
	Where       string    `json:"where,omitempty"`
	ParentID    string    `json:"parentId,omitempty"`
	IsolationID string    `json:"quarantine,omitempty"`
	Startup     string    `json:"startup,omitempty"`
	ChangedAt   time.Time `json:"changedAt,omitzero"`
	Path        string    `json:"path"`
	SHA256      string    `json:"sha256"`
}

// DisputeStep is one step of "Not mine".
type DisputeStep struct {
	Unverified []RepairTarget `json:"unverified,omitempty"`
	Limited    bool           `json:"limited,omitempty"`
	Repairs    []RepairItem   `json:"cleanup,omitempty"`
	Copies     int            `json:"copies,omitempty"` // Other running copies ended after the original quit.
	ID         string         `json:"id"`               // one of the Step* names
	State      string         `json:"state"`            // one of the step states
	Words      string         `json:"words"`            // what was done, or why not, in a sentence
	Time       time.Time      `json:"time"`
	Undone     time.Time      `json:"undone,omitzero"`
	// What undoing it puts back.
	Rules       []config.IgnoreRule `json:"rules,omitempty"`      // rules: the rules taken away
	Entry       *config.BlockEntry  `json:"entry,omitempty"`      // block, high-alert: the entry added
	IsolationID string              `json:"quarantine,omitempty"` // quarantine: the item's ID
	File        string              `json:"file,omitempty"`       // quarantine: the file's name (a launcher's script: a.ps1, not powershell.exe)
	Path        string              `json:"path,omitempty"`       // internet: the program cut off; let-go: the script offered
	// Kept: internet, where this computer can't cut one program off by
	// itself (Linux, macOS): the cut the catch made is still there (its
	// processes, its file on the record of blocked programs), and stays.
	// Not undone from here: it goes with the catch's own block.
	Kept     bool      `json:"kept,omitempty"`
	Programs []string  `json:"programs,omitempty"` // let-go: what was let go ("powershell.exe (pid 5400)")
	Host     string    `json:"host,omitempty"`     // let-go: the program that was running the file offered (wscript.exe)
	Ran      []HostRan `json:"ran,omitempty"`      // let-go: the hosts above it ended with it, and what each was running
}

// HostRan is a host program above a caught one, ended with it by "Not
// mine": it was running what nobody vouches for (config.FrozenProcess
// Runs, Script: from ABA's record of process starts).
type HostRan struct {
	Host string `json:"host"`           // wscript.exe
	Runs string `json:"runs"`           // config.Run*
	What string `json:"what,omitempty"` // the file, the web address or the command
}

// splitPath is p's folder and name, a Windows path's too on any system.
func splitPath(p string) (dir, file string) {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return "", p
	}
	if i == 0 || i == 2 && p[1] == ':' {
		return p[:i+1], p[i+1:]
	}
	return p[:i], p[i+1:]
}

// Words is what h was running, in a sentence: "wscript.exe was running
// invoice.js from C:\Users\a\Downloads."
func (h HostRan) Words() string {
	switch h.Runs {
	case config.RunScript, config.RunDLL:
		if h.What != "" {
			dir, file := splitPath(h.What)
			if dir == "" {
				return h.Host + " was running " + file + "."
			}
			return h.Host + " was running " + file + " from " + dir + "."
		}
	case config.RunURL:
		if h.What != "" {
			return h.Host + " was running a web address: " + h.What + "."
		}
	case config.RunCommand:
		if h.What != "" {
			return h.Host + " was running a command: " + h.What + "."
		}
		return h.Host + " was running a hidden command."
	}
	return h.Host + " was running something ABA has no record of."
}

// Undoable reports whether the step can be undone now.
func (s DisputeStep) Undoable() bool {
	if s.State != StepDone || s.Kept {
		return false
	}
	switch s.ID {
	case StepRepair:
		return len(s.Repairs) > 0
	case StepBlock, StepHighAlert, StepRules, StepIsolate, StepInternet:
		return true
	case StepLetGo:
		return s.IsolationID != "" // (the script, once put into quarantine)
	}
	return false
}

// Step is the step named id (nil: none).
func (n *Dispute) Step(id string) *DisputeStep {
	if n == nil {
		return nil
	}
	for i := range n.Steps {
		if n.Steps[i].ID == id {
			return &n.Steps[i]
		}
	}
	return nil
}

// Active reports whether "Not mine" was said and not all undone since.
func (n *Dispute) Active() bool { return n != nil && n.Undone.IsZero() }

// StepKey identifies a step of "Do these now" by its words: a tick stays on
// the step it was given to, even when the list is made again after a refresh and steps come and go around it.
func StepKey(step string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(step)))
	return hex.EncodeToString(h[:6])
}

func Todo(a *Alert) (steps []string, urgent bool) {
	if ap := a.Findings; ap != nil && !ap.Finished.IsZero() && len(ap.Steps) > 0 {
		return ap.Steps, ap.Answer == AnswerRead
	}
	if a.Tier != config.TierCritical || a.Test || a.Process == nil {
		return nil, false
	}
	return Checklist(a), true
}

// Ticked reports whether the step with key k is ticked off.
func (a *Alert) Ticked(k string) bool {
	for _, t := range a.Ticks {
		if t == k {
			return true
		}
	}
	return false
}

// SetTick ticks the step with key k off (on) or not.
func (a *Alert) SetTick(k string, on bool) {
	out := a.Ticks[:0:0]
	for _, t := range a.Ticks {
		if t != k {
			out = append(out, t)
		}
	}
	if on {
		out = append(out, k)
	}
	a.Ticks = out
}

// The three answers a background check gives to "did it take my real data?".
const (
	AnswerRead    = "read"        // it opened real things: here they are, act now
	AnswerNoSign  = "no-sign"     // no sign it did, over everything ABA was watching
	AnswerUnknown = "cannot-tell" // ABA can't tell, and says why
)

// The three answers to "did anything leave this PC before it was frozen?",
// from ABA's network record.
const (
	SentNothing = "nothing"     // the record proves nothing it ran sent anything once it had your data
	SentSome    = "sent"        // it (or something it started) connected out after opening your data
	SentUnknown = "cannot-tell" // ABA can't tell, and says why
)

// Findings is what ABA found out about a caught program while it was frozen.
// Everything in it is something ABA saw; where it couldn't see, it says so.
type Findings struct {
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`

	Answer   string   `json:"answer"`
	Headline string   `json:"headline"`
	Summary  []string `json:"summary,omitempty"` // a few lines that explain the answer
	Steps    []string `json:"steps,omitempty"`   // what to do about what it read (or may have)
	Unsure   []string `json:"unsure,omitempty"`  // why ABA can't tell, when it can't
	Leads    []string `json:"leads,omitempty"`   // things that point to a theft without proving it
	// Sent answers whether anything left this PC before the freeze (one of
	// the Sent* constants; "" when it wasn't looked at), SentWhy why ABA
	// can't tell when it can't, and Sends what the network record saw it
	// send.
	Sent    string    `json:"sent,omitempty"`
	SentWhy []string  `json:"sentWhy,omitempty"`
	Sends   []NetSend `json:"sends,omitempty"`
	// KeptSendingMS: the network record saw it send for this long after ABA
	// froze it (LateBytes out), so the freeze didn't stop it at once. Zero:
	// nothing after the freeze (or the freeze time isn't known).
	KeptSendingMS int64 `json:"keptSendingMs,omitempty"`
	LateBytes     int64 `json:"lateBytes,omitempty"`
	// RanAgain: ABA saw it run again after the freeze, and froze it again.
	RanAgain bool `json:"ranAgain,omitempty"`

	ProcessStart time.Time    `json:"processStart,omitempty"` // when the first of its processes started
	BaitAt       time.Time    `json:"baitAt,omitempty"`
	Reads        []StoreRead  `json:"reads,omitempty"`
	Watched      []StoreWatch `json:"watched,omitempty"`
	OpenFiles    []FileSeen   `json:"openFiles,omitempty"`
	Staged       []Staged     `json:"staged,omitempty"`
	StagedWhere  []string     `json:"stagedWhere,omitempty"` // the folders looked through for staged files
	// StagedGuess: when it started wasn't known, so Staged are the files
	// that appeared in the 10 minutes before the catch, anyone's: they may
	// have nothing to do with it.
	StagedGuess bool `json:"stagedGuess,omitempty"`
	// Unpacked are folders of the program's own code that appeared while it
	// ran (a self-unpacking program's libraries): counted, not listed.
	Unpacked []Unpacked `json:"unpacked,omitempty"`
	// Left is what it left behind that will start it again (a copy of itself
	// in a startup folder…), in words.
	Left []string `json:"left,omitempty"`
	// StartsAgain: the entries of the Startup list that start it again (they
	// run its file, or a byte-for-byte copy of it), the ones Left tells of.
	StartsAgain []StartItem `json:"startsAgain,omitempty"`
	// StartsLook: StartsPending while ABA still looks through the rest of
	// the Startup list (it runs alongside the background check and never holds the
	// report up: the full list takes seconds on Windows), StartsDone once
	// StartsAgain is all of it; "" not looked at.
	StartsLook string    `json:"startsLook,omitempty"`
	Addresses  []Address `json:"addresses,omitempty"`

	MemoryScanned    int64           `json:"memoryScanned,omitempty"` // bytes of its memory looked through
	AttackerWallet   string          `json:"attackerWallet,omitempty"`
	WalletNote       string          `json:"walletNote,omitempty"`  // what the wallet is ("" means a clipper's swapped-in one)
	Evidence         string          `json:"evidence,omitempty"`    // the folder the evidence was saved to
	MemoryImage      bool            `json:"memoryImage,omitempty"` // the evidence includes a copy of its memory
	Notes            []string        `json:"notes,omitempty"`       // what couldn't be looked at, and why
	AffectedPrograms json.RawMessage `json:"clients,omitempty"`
}

// StoreRead is a real store's file the program opened, for certain.
type StoreRead struct {
	Store string    `json:"store"`
	Name  string    `json:"name"` // "your Chrome"
	Kind  string    `json:"kind"`
	Path  string    `json:"path"`
	At    time.Time `json:"at"`
	Count int       `json:"count,omitempty"`
	PID   uint32    `json:"pid,omitempty"`
	Image string    `json:"image,omitempty"`
	How   string    `json:"how"` // how ABA knows: "the flight recorder saw it open it", "it has it open"
}

// NetSend is what one of the program's processes sent to one address.
type NetSend struct {
	PID   uint32    `json:"pid"`
	Image string    `json:"image,omitempty"`
	Via   string    `json:"via,omitempty"` // "started by pid 812": a program it started
	To    string    `json:"to"`            // address:port; "" for more addresses than ABA keeps apart
	Name  string    `json:"name,omitempty"`
	LAN   bool      `json:"lan,omitempty"` // on the local network
	UDP   bool      `json:"udp,omitempty"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Bytes int64     `json:"bytes"`
	Conns int       `json:"conns,omitempty"`
	// After: some of it was sent after it opened your data (or, when ABA
	// doesn't know when that was, while it ran), roughly BytesAfter bytes.
	After      bool  `json:"after"`
	BytesAfter int64 `json:"bytesAfter,omitempty"`
	// Since: it was already sending (from Since) when it opened your data,
	// and went on; First is then when it opened your data. The record can't
	// part the bytes of one burst, so Bytes covers the whole of it.
	Since time.Time `json:"since,omitempty"`
}

// StoreWatch is how well one real store was watched while the program ran.
type StoreWatch struct {
	Store   string    `json:"store"`
	Name    string    `json:"name"`
	Kind    string    `json:"kind,omitempty"`
	Watched bool      `json:"watched"`
	Absent  bool      `json:"absent,omitempty"`
	Since   time.Time `json:"since,omitempty"`
	Why     string    `json:"why,omitempty"`
}

// FileSeen is a file the program has open.
type FileSeen struct {
	Path string `json:"path"`
	PID  uint32 `json:"pid"`
	What string `json:"what,omitempty"` // "a bait", "your real Chrome's file"
}

// Staged is a file that appeared while the program ran, where stealers put
// what they collect.
type Staged struct {
	Path     string         `json:"path"`
	Size     int64          `json:"size"`
	Appeared time.Time      `json:"appeared"`
	HeldOpen bool           `json:"heldOpen,omitempty"` // the program has it open: certainly its
	What     string         `json:"what,omitempty"`
	Archive  string         `json:"archive,omitempty"` // zip, tar…
	Entries  []ArchiveEntry `json:"entries,omitempty"`
	More     int            `json:"more,omitempty"`  // entries not listed
	Saved    string         `json:"saved,omitempty"` // its copy in the evidence folder
}

// Unpacked is a folder of a program's own code that appeared while it ran.
type Unpacked struct {
	Dir   string `json:"dir"`
	Files int    `json:"files"`
	Size  int64  `json:"size"`
}

// ArchiveEntry is one file inside a staged archive.
type ArchiveEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	What string `json:"what,omitempty"`
}

// Address is somewhere the program may have been sending to.
type Address struct {
	Kind  string `json:"kind"` // telegram-bot, discord-webhook, hidden-lookup, url, connection
	Value string `json:"value"`
	Where string `json:"where"` // memory, file, memory+file, connection
}

// NewID returns a sortable, unique alert ID.
func NewID(t time.Time) string {
	b := make([]byte, 2)
	rand.Read(b)
	return t.Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

func (a *Alert) Did(act config.Action) bool {
	for _, r := range a.Actions {
		if r.Action == act && r.OK {
			return true
		}
	}
	return false
}

func (a *Alert) AddAction(act config.Action, err error, detail string) {
	r := ActionResult{Action: act, OK: err == nil, Detail: detail, Time: time.Now()}
	if err != nil {
		r.Detail = strings.TrimSpace(detail + " " + err.Error())
	}
	a.Actions = append(a.Actions, r)
}

// Share is whose the file server's open of a bait was: the accounts, the
// computers they came from (other than this one), and whether one came
// from this computer itself.
type Share struct {
	Recovery string        `json:"recovery,omitempty"` // server-side check, never confirmation that the guard is armed
	Sources  []ShareSource `json:"sources,omitempty"`  // user and possible origins of each distinct open

	Users []string `json:"users,omitempty"`
	From  []string `json:"from,omitempty"`
	Here  bool     `json:"here,omitempty"`
}

// ShareSource keeps a possible origin tied to the account Windows reported.
// Earlier alerts contain only the combined Users, From and Here fields.
type ShareSource struct {
	User string   `json:"user,omitempty"`
	From []string `json:"from,omitempty"`
	Here bool     `json:"here,omitempty"`
}

const (
	ShareUnverified = "unverified"
	ShareOpen       = "open"
	ShareUnlisted   = "unlisted"
	ShareClosed     = "closed"
)

// Status keeps old alerts and unknown future states inconclusive.
func (s *Share) Status() string {
	switch s.Recovery {
	case ShareUnverified, ShareOpen, ShareUnlisted, ShareClosed:
		return s.Recovery
	}
	return "unknown"
}

// Origins is safe for display even if an account or computer name includes
// directional marks or line breaks. Do not infer pairings in older records.
func (s *Share) Origins() []ShareSource {
	rows := s.Sources
	if len(rows) == 0 {
		rows = []ShareSource{{User: strings.Join(s.Users, ", "), From: s.From, Here: s.Here}}
	}
	out := make([]ShareSource, len(rows))
	for i, r := range rows {
		out[i] = ShareSource{User: Visible(r.User), Here: r.Here}
		for _, name := range r.From {
			out[i].From = append(out[i].From, Visible(name))
		}
	}
	return out
}

// Who is a Share in a few words: "bob on 192.168.1.20", "bob on this PC".
func (s *Share) Who() string {
	who := strings.Join(s.Users, ", ")
	if who == "" {
		who = "an account"
	}
	where := append([]string(nil), s.From...)
	if s.Here {
		where = append(where, "this "+platform.PC)
	}
	if len(where) == 0 {
		return who + " through a network share"
	}
	return who + " on " + strings.Join(where, ", ")
}

// ExeName is the reader's file name, or a placeholder. An alert without a
// process is one ABA raises itself (a decoy retired, a bait put back), or
// one about a read through a network share (who it was, never "ABA").
func (a *Alert) ExeName() string {
	if a.Process == nil && a.Share != nil {
		return a.Share.Who()
	}
	if a.Process == nil {
		return "ABA"
	}
	if a.Process.Image == "" {
		if a.Process != nil && a.Process.PID == 4 {
			return "System (kernel / network share)"
		}
		return "unknown process"
	}
	return procinfo.BaseName(a.Process.Image)
}

// ShownName is what an alert calls the program in its words: the script
// when a launcher ran one (wl-paste --watch ~/Downloads/swap.sh, python3
// thief.py, wscript evil.vbs), since that's what the person can recognise
// and what "Not mine" deals with; otherwise the program (ExeName). The
// program itself is still named wherever it's described (the program's
// card, the "ran inside" chain).
//
// A tool you typed at a terminal that was done before ABA heard of it (a
// Mac's cat, put down to the zsh it ran in: Process.Opener) is named by
// the tool: "cat opened…", not "zsh opened…".
//
// A privacy alert (no process: ABA raised it) names the app it's about
// (sshd for someone signed in over SSH), never "ABA".
func (a *Alert) ShownName() string {
	if a.Process == nil && a.Privacy != nil && a.Privacy.App != "" {
		return a.Privacy.App
	}
	if a.Verdict.App != "" && a.Process != nil {
		return a.Verdict.App // (the app the program is part of: the same whichever of its tools read)
	}
	if a.Process != nil {
		if h := a.Process.Hosted; h != nil && h.Kind == "script" && h.Path != "" && !h.Remote && h.Bait == "" {
			if n := baseOf(h.Path); n != "" {
				return n
			}
		}
		if a.Process.Hosted == nil && a.Process.Opener != "" && a.Verdict.Typed {
			if n := baseOf(a.Process.Opener); n != "" {
				return n
			}
		}
	}
	return a.ExeName()
}

// baseOf is a path's file name, by either separator (an alert from
// another system read anywhere).
func baseOf(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// BrowserName is what people call the browser whose executable is image
// ("Chrome" for chrome.exe), or else the executable's name. image may be a
// Windows path on any system (an alert shown elsewhere, a test), so both
// separators count: no browser's file name has either.
func BrowserName(image string) string {
	base := image
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	switch strings.TrimSuffix(strings.ToLower(base), ".exe") {
	case "chrome", "google-chrome", "google chrome":
		return "Chrome"
	case "msedge", "microsoft-edge", "microsoft edge":
		return "Edge"
	case "brave", "brave-browser", "brave browser":
		return "Brave"
	case "firefox", "firefox-bin", "firefox-esr":
		return "Firefox"
	case "com.apple.webkit.networking": // (Safari's network process: classify webNetworkProcess)
		return "Safari"
	}
	return base
}

func file(id string) string { return filepath.Join(paths.AlertsDir(), id+".json") }

// Gone reports whether alert id's file is surely not there any more (by its
// full ID). Any other error than "doesn't exist" counts as there.
func Gone(id string) bool {
	if id == "" || strings.ContainsAny(id, `/\`) {
		return false
	}
	_, err := os.Stat(file(id))
	return errors.Is(err, os.ErrNotExist)
}

// SaveFromService is how the service saves an alert, every time, including
// again later (a background check finished, more of what the program did): it keeps
// what was written to the alert's file meanwhile by you, through the CLI
// (`aba resume`, `kill`, `release`, `trust`, a popup's answer). See Merge.
func SaveFromService(a *Alert) error {
	// Read, merge and write under the alerts lock: the CLI's Update can't
	// land in between and be written over. (Saved even without the lock:
	// the alert matters more.)
	if unlock, err := config.LockAlerts(); err == nil {
		defer unlock()
	}
	if b, err := os.ReadFile(file(a.ID)); err == nil {
		var disk Alert
		if json.Unmarshal(b, &disk) == nil {
			return Save(Merge(&disk, a))
		}
	}
	return Save(a)
}

func Merge(disk, svc *Alert) *Alert {
	if disk == nil {
		return svc
	}
	out := *svc
	if disk.Status == "resolved" {
		out.Status, out.Note = disk.Status, disk.Note
	}
	if out.Note == "" {
		out.Note = disk.Note // (what the CLI said while leaving it open: a kill that left the browser cut off)
	}
	if out.Undone.IsZero() {
		out.Undone = disk.Undone
	}
	out.Actions = append([]ActionResult(nil), svc.Actions...)
	for _, d := range disk.Actions {
		seen := false
		for _, s := range svc.Actions {
			seen = seen || (s.Action == d.Action && s.OK == d.OK && s.Detail == d.Detail && s.Time.Equal(d.Time))
		}
		if !seen {
			out.Actions = append(out.Actions, d)
		}
	}
	out.Baits = append([]BaitHit(nil), svc.Baits...)
	for _, d := range disk.Baits {
		seen := false
		for _, s := range svc.Baits {
			seen = seen || (paths.Same(s.Path, d.Path) && s.Access == d.Access && s.ID == d.ID && s.AccountID == d.AccountID)
		}
		if !seen {
			out.Baits = append(out.Baits, d)
		}
	}
	// Keep the latest answers from disk.
	out.Ticks, out.AddressHistory, out.Dispute = disk.Ticks, disk.AddressHistory, disk.Dispute
	out.Returns, out.ReturnsMore, out.ReturnToast = disk.Returns, disk.ReturnsMore, disk.ReturnToast
	out.Reputation = reputation.Merge(append([]reputation.Result(nil), disk.Reputation...), svc.Reputation...)
	switch {
	case out.Findings == nil:
		out.Findings = disk.Findings
	case disk.Findings != nil && out.Findings.Evidence == "" && disk.Findings.Evidence != "":
		ap := *out.Findings
		ap.Evidence, ap.MemoryImage = disk.Findings.Evidence, disk.Findings.MemoryImage
		out.Findings = &ap
	}
	// What starts it again, found after the background check was saved: the file's.
	if out.Findings != nil && disk.Findings != nil && out.Findings.StartsLook == StartsPending && disk.Findings.StartsLook == StartsDone {
		ap := *out.Findings
		ap.StartsAgain, ap.StartsLook = disk.Findings.StartsAgain, StartsDone
		out.Findings = &ap
	}
	return &out
}

// Save writes the alert (admin only).
func Save(a *Alert) error {
	if err := os.MkdirAll(paths.AlertsDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := file(a.ID) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	// The app, the CLI or a script may be reading the alert just now, and
	// Windows won't replace a file that is open: tried again for a moment,
	// or the update (a background check, a fingerprint lookup) would be lost.
	for try := 0; ; try++ {
		if err = os.Rename(tmp, file(a.ID)); err == nil || try == renameTries {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// renameTries is how often Save tries to replace an alert someone is
// reading (25 ms apart: about a second in all).
const renameTries = 40

// Load reads an alert by full ID or unique prefix/suffix.
func Load(id string) (*Alert, error) {
	if id == "" {
		return nil, errors.New("no alert ID")
	}
	b, err := os.ReadFile(file(id))
	if errors.Is(err, os.ErrNotExist) {
		all, listErr := ids()
		if listErr != nil {
			return nil, listErr
		}
		var matches []string
		for _, x := range all {
			if strings.HasPrefix(x, id) || strings.HasSuffix(x, id) {
				matches = append(matches, x)
			}
		}
		switch len(matches) {
		case 0:
			return nil, fmt.Errorf("no alert %q", id)
		case 1:
			id = matches[0]
			b, err = os.ReadFile(file(id))
		default:
			return nil, ambiguous(id, matches)
		}
	}
	if err != nil {
		return nil, err
	}
	return decodeAlert(b, id)
}

func decodeAlert(b []byte, id string) (*Alert, error) {
	var a Alert
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	if a.ID == "" || a.ID != id && !(paths.FoldsCase() && strings.EqualFold(a.ID, id)) {
		return nil, fmt.Errorf("alert %q has a missing or different ID", id)
	}
	return &a, nil
}

func ids() ([]string, error) {
	entries, err := os.ReadDir(paths.AlertsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if n := e.Name(); e.Type().IsRegular() && strings.HasSuffix(n, ".json") && n != ".json" {
			out = append(out, strings.TrimSuffix(n, ".json"))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

// List returns up to limit alerts, newest first (limit <= 0: all).
func List(limit int) ([]*Alert, error) {
	all, err := ids()
	if err != nil {
		return nil, err
	}
	return listAt(paths.AlertsDir(), all, limit), nil
}

// IDs sort by second, then by a random suffix. Read the whole last
// second before applying the limit so even List(1) gets the newest alert.
func listAt(dir string, all []string, limit int) []*Alert {
	out, _ := readList(dir, all, limit)
	return out
}

func readList(dir string, all []string, limit int) (out []*Alert, incomplete bool) {
	var boundary string
	for _, id := range all {
		if boundary != "" && !strings.HasPrefix(id, boundary) {
			break
		}
		b, err := os.ReadFile(filepath.Join(dir, id+".json"))
		if err != nil {
			incomplete = true
			continue
		}
		a, err := decodeAlert(b, id)
		if err != nil {
			incomplete = true
			continue
		}
		out = append(out, a)
		if limit > 0 && len(out) == limit {
			boundary = id[:strings.LastIndexByte(id, '-')+1]
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, incomplete
}

// Window is how many of the newest alerts the app's screens read, and the
// counts in the status file anyone may read (the locked view) look at: the
// same ones, so the two say the same. History can page beyond this window.
const Window = 500

// Counts returns how many alerts there are, and how many of the newest
// (Window) are still open.
func Counts() (total, open int) {
	total, open, _, _ = CountsIn(nil)
	return total, open
}

// CountsIn is Counts, how many of those open alerts wait for an answer
// (see Answers), and how many have their program cut off in st now (see
// CutOff); both 0 when st is nil.
func CountsIn(st *config.State) (total, open, waiting, cutOff int) {
	total, open, waiting, cutOff, _ = Summary(st)
	return total, open, waiting, cutOff
}

// Summary is CountsIn and the newest alert that wasn't only noted (see
// Latest), from one read of the alerts.
func Summary(st *config.State) (total, open, waiting, cutOff int, latest *Alert) {
	all, _ := ids()
	list := listAt(paths.AlertsDir(), all, Window)
	open, waiting, cutOff = CountsOf(list, st)
	return len(all), open, waiting, cutOff, Latest(list)
}

// CountsOf is CountsIn's counts of the alerts in list.
func CountsOf(list []*Alert, st *config.State) (open, waiting, cutOff int) {
	for _, a := range list {
		if a == nil || a.Status != "open" {
			continue
		}
		open++
		if st != nil && CutOff(a, st) {
			cutOff++
		}
		if st != nil && len(Answers(a, st)) > 0 {
			waiting++
		}
	}
	return open, waiting, cutOff
}

// Latest is the newest alert in list (newest first, as List gives them)
// that wasn't only noted: a catch, a warning or ABA's safe test, what the
// person was told about. nil: none.
func Latest(list []*Alert) *Alert {
	for _, a := range list {
		if a != nil && a.Status != StatusNoted {
			return a
		}
	}
	return nil
}

// Answers are the answers alert a waits for, in order (the popup's and the
// app's buttons): "kill", "resume", "trust", "release". None: it waits for
// nothing (answered, a test, or nothing of it is held any more).
func Answers(a *Alert, st *config.State) []string {
	out := []string{}
	if a == nil || st == nil || a.Status != "open" || a.Test || a.Process == nil {
		return out
	}
	held := st.IsFrozen(a.ID) || blockedFor(st, a.ID)
	isolated := st.Isolation != nil && st.Isolation.AlertID == a.ID
	switch {
	case a.Verdict.Remote != nil:
		// A bait opened during a remote session: "End it" (Keep it cut)
		// ends the frozen tool, or keeps a disconnected session ended;
		// "It was me" lets the tool run again and keeps quiet for the
		// rest of that session. Never "It's mine": the program that
		// opened the bait is the person's Notepad, not to be trusted for
		// what someone else did with it.
		if held || (a.Verdict.Remote.Cut && a.Verdict.Remote.Hosted) {
			out = append(out, "kill")
		}
		out = append(out, "resume")
	case a.Verdict.KeepRunning:
		// The browser itself is never killed; the program that put its
		// code in it, frozen, can be (see InjectorNames).
		if st.IsFrozen(a.ID) {
			out = append(out, "kill")
		}
		if held {
			out = append(out, "resume")
		}
	case a.Verdict.Host, a.Kind == KindPoolClient, a.Kind == KindPassword, a.Kind == KindElevate,
		a.Kind == KindOnline, a.Kind == KindAutostart, a.Kind == KindDNSBlock:
		// These catches can be ended or resumed, never trusted from an alert.
		if held {
			out = append(out, "kill", "resume")
		}
	case Trustable(a):
		if held {
			out = append(out, "kill", "resume")
		}
		out = append(out, "trust")
	}
	if isolated {
		out = append(out, "release")
	}
	return out
}

// Trustable reports whether "It's mine" can be said about alert a's
// program: a program of its own that read, wrote, deleted, swapped or went
// at Windows Security (never a host program, a browser left running, a
// miner, a password prompt or a way around the admin prompt). Answers
// offers it while a waits; the app keeps offering it after a kill too.
func Trustable(a *Alert) bool {
	if a == nil || a.Test || a.Process == nil || a.Process.Image == "" || a.Verdict.KeepRunning || a.Verdict.Host || a.Verdict.Remote != nil {
		return false
	}
	return a.Kind == KindRead || a.Kind == KindClipper || a.Kind == KindWrite || a.Kind == KindDelete || a.Kind == KindDefender || a.Kind == KindDesktop
}

// CutOff reports whether a is waiting for an answer while its program's
// internet is cut (it isn't frozen, but it's held: "Something is frozen").
// The app's Home and its locked view both decide by this, so they agree. A
// test is never waiting; a program you killed stays cut off for good, but
// its alert is answered.
func CutOff(a *Alert, st *config.State) bool {
	return a != nil && st != nil && a.Status == "open" && !a.Test && a.Process != nil && blockedFor(st, a.ID)
}

func blockedFor(st *config.State, id string) bool {
	for _, b := range st.Blocked {
		if b.AlertID == id {
			return true
		}
	}
	return false
}

// Update loads, modifies and saves an alert, under the alerts lock (see
// SaveFromService).
func Update(id string, fn func(*Alert)) (*Alert, error) {
	unlock, err := config.LockAlerts()
	if err != nil {
		return nil, err
	}
	defer unlock()
	a, err := Load(id)
	if err != nil {
		return nil, err
	}
	fn(a)
	return a, Save(a)
}

// Checklist is what to do after a critical detection.
func Checklist(a *Alert) []string {
	var steps []string
	if a.Kind == KindDefender {
		// It hid from Defender or opened the browser's passwords to other
		// programs: what it came for is usually a stealer's job.
		steps = []string{
			"Kill it unless you know exactly what it is (Yes in the alert, or `aba kill` with the alert's number).",
			"Open Windows Security > Virus & threat protection > Manage settings: check that real-time protection is on and that Exclusions lists nothing you don't recognise. ABA put back what it saw changed; look anyway.",
			"Run a full Microsoft Defender scan, and an offline scan (Windows Security > Scan options > Microsoft Defender Offline scan): what the program hid may still be on this " + platform.PC + ".",
			"From another device (your phone), change your passwords: email first, then banking and anything saved in this " + platform.PC + "'s browsers. Then use 'Sign out of all devices' where you can.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindDesktop {
		// Someone could use the person's logged-in accounts through the
		// hidden app: what matters is cutting them off from those.
		steps = []string{
			"Kill it unless you know exactly what it is (Yes in the alert, or `aba kill` with the alert's number).",
			"From another device (your phone), change the passwords of what you're logged in to in this " + platform.PC + "'s browsers and mail, email first, then banking. Then use 'Sign out of all devices' (or 'of all sessions') where you can.",
			"Check your email, bank and crypto accounts for anything you didn't do (sent mail, new forwarding rules, payments, withdrawals).",
			"Check recent downloads and email attachments. Look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindPoolClient {
		// A miner costs you electricity and speed, not data; but what
		// brought it often brought a stealer too, and it comes back by
		// itself if what starts it stays.
		steps = []string{
			"If you didn't start a miner yourself: kill it (Yes in the alert, or `aba kill` with the alert's number).",
			"Miners come back by themselves. Look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise, and in the alert for where the program came from.",
			"What brings a miner (a cracked game, a cheat, a \"free\" tool) often brings a stealer too. From another device, change your important passwords, email first.",
			"You can report the wallet in the alert to the mining pool it wanted: pools block wallets that malware mines for.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindElevate {
		// Going around the prompt is the step before the damage: what
		// ran as administrator can switch protection off and make itself
		// start again.
		steps = []string{
			"Kill the program (Yes in the alert, or `aba kill` with the alert's number) if it's still frozen.",
			"Something that tries to get administrator rights without asking you usually came with a download (a crack, a cheat, a \"free\" tool): think back to what you ran just before, and delete it.",
			"It may have made itself start again: look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise.",
			"Check that Windows Security is still on (real-time protection, no exclusions you didn't add).",
			"From another device, change your important passwords, email first, if anything ran as administrator before ABA stopped it.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindPassword {
		// What it was after is the login password, and with it the
		// keychain: the passwords saved on this Mac.
		steps = []string{
			"If a window asking for your password is still on the screen, don't type in it: it's the stealer's. Kill the program (Yes in the alert, or `aba kill` with the alert's number) and the window goes with it.",
			"If you typed your password into a window like that before ABA caught it: from another device, change your Mac's login password first, then your Apple Account and email passwords. Your keychain and your browsers' saved passwords may have been read: change those that matter, and log out everywhere.",
			"Crypto: if a wallet app is on this Mac, move funds to a NEW wallet created on a clean device.",
			"Think back to what you ran just before (a download, a disk image, a command you pasted into Terminal from a web page): that's where it came from. Delete it.",
			platform.CleanupStep,
		}
	} else if a.Kind == KindClipper {
		// A clipper changes what you paste; it doesn't need to read files.
		// What it costs you is a payment sent to the wrong wallet.
		steps = []string{
			"Don't send crypto from this " + platform.PC + " until it's cleaned. Anywhere you must paste an address, compare every character with the real one on another device.",
			"From another device, check your recent crypto transfers. One sent to an address you don't recognise went to the attacker: contact the exchange's or wallet's support right away.",
			"Clippers often come with a stealer. From another device (your phone), change your passwords, email first, and move crypto to a NEW wallet created on a clean device.",
			platform.CleanupStep,
		}
	} else {
		steps = []string{
			"Keep this " + platform.PC + " offline. Don't log in to anything from it until it's cleaned.",
			"From another device (your phone), change your passwords: email first (it resets everything else), then banking, then anything saved in this " + platform.PC + "'s browsers.",
			"Log out everywhere: stolen browser cookies keep sessions alive after a password change. Use 'Sign out of all devices' for Google, Microsoft, Discord, Steam, Telegram (Settings > Devices > Terminate all), social media.",
			"Crypto: move funds to a NEW wallet created on a clean device. Treat every seed phrase this " + platform.PC + " has ever seen as burned.",
			"Turn on 2FA with an authenticator app (not SMS) for important accounts.",
			platform.CleanupStep,
		}
	}
	switch p := a.Process; {
	case p != nil && p.Hosted.File() && p.Hosted.SHA256 != "":
		// A host program's own file is Windows': what it ran is the one to look up.
		n := p.Hosted.Noun()
		if n != "DLL" {
			n = strings.ToLower(n)
		}
		steps = append(steps, "Look the "+n+" it ran up on VirusTotal from another device: https://www.virustotal.com/gui/file/"+p.Hosted.SHA256)
	case p != nil && p.SHA256 != "":
		steps = append(steps, "Look the file up on VirusTotal from another device: https://www.virustotal.com/gui/file/"+p.SHA256)
	}
	return steps
}

// ShortID is the end of an alert's ID that no other alert's ID shares:
// what commands about it are typed with (Load finds the alert from it).
// Its last part (0afa) as a rule; when another alert's ends the same way,
// with the time before it (171205-0afa), or the whole ID.
func ShortID(id string) string {
	return shortAmong(id, cachedIDs())
}

func shortAmong(id string, all []string) string {
	segs := strings.Split(id, "-")
	for n := 1; n < len(segs); n++ {
		s := strings.Join(segs[len(segs)-n:], "-")
		clash := false
		for _, x := range all {
			if x != id && (strings.HasSuffix(x, s) || strings.HasPrefix(x, s)) {
				clash = true
				break
			}
		}
		if !clash {
			return s
		}
	}
	return id
}

// The alert IDs on record, read at most every couple of seconds (a list
// of alerts asks once per row).
var idCache struct {
	sync.Mutex
	ids []string
	at  time.Time
}

func cachedIDs() []string {
	idCache.Lock()
	defer idCache.Unlock()
	if testing.Testing() {
		return nil // (never this computer's real alerts: the last part, as a rule)
	}
	if idCache.ids == nil || time.Since(idCache.at) > 2*time.Second {
		idCache.ids, _ = ids()
		idCache.at = time.Now()
	}
	return idCache.ids
}

// ambiguous is Load's refusal for a short ID more than one alert ends
// with: each of them, by full ID, time and program, to pick from.
func ambiguous(id string, matches []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%q matches %d alerts; use the full ID of the one you mean:", id, len(matches))
	for _, m := range matches {
		line := "\n  " + m
		if bs, err := os.ReadFile(file(m)); err == nil {
			a := &Alert{}
			if json.Unmarshal(bs, a) == nil {
				line += "  " + a.Time.Local().Format("Jan 2 15:04:05")
				if n := a.ExeName(); n != "" {
					line += "  " + n
				}
			}
		}
		b.WriteString(line)
	}
	return errors.New(b.String())
}

// ScannerOffered says whether "This is my scanner" is offered for a: trust's
// ScannerOffer, set by package trust (alerts can't import it). Nil (no trust
// package in the program): never offered.
var ScannerOffered func(*Alert) bool

// NextSteps are the commands that answer an alert that's still open, each
// with what it does, in the order they're offered: the same list the
// terminal (`aba alerts show`) shows. None for an
// alert that's answered, a test, or one that isn't about a program reading.
func NextSteps(a *Alert) [][2]string {
	if a == nil || a.Status != "open" || a.Process == nil || a.Test || a.Kind != KindRead {
		return nil
	}
	id := ShortID(a.ID)
	held := a.Did(config.ActionFreeze) || a.Did(config.ActionBlockProgram)
	var rows [][2]string
	switch {
	case a.Verdict.KeepRunning:
		// The browser you're using: never killed, and never trusted for a
		// fake profile. The program that put its code in it can be killed.
		b := BrowserName(a.ExeName())
		inj := InjectorNames(a)
		if len(inj) > 0 && !a.Did(config.ActionKill) {
			rows = append(rows, [2]string{"aba kill " + id, "end " + strings.Join(inj, ", ") + ", the program that put its code into " + b + " (" + b + " keeps running, still cut off)"})
		}
		switch {
		case len(inj) > 0 && !a.Did(config.ActionKill):
			rows = append(rows, [2]string{"aba resume " + id, "not sure: let " + strings.Join(inj, ", ") + " run again and give " + b + " its internet back (nothing gets trusted)"})
		case a.Did(config.ActionBlockProgram):
			rows = append(rows, [2]string{"aba resume " + id, "give " + b + " its internet back (nothing gets trusted)"})
		}
	case a.Verdict.Host:
		if held {
			rows = append(rows, [2]string{"aba kill " + id, "end that browser and what started it"},
				[2]string{"aba resume " + id, "not sure: let them run again, without trusting them"})
		}
	default:
		if held {
			rows = append(rows, [2]string{"aba kill " + id, "it's malware: end it (it stays cut off)"})
		}
		if Trustable(a) {
			rows = append(rows, [2]string{"aba trust " + id, "it's yours: undo everything and stop alerting about it"})
			if ScannerOffered != nil && ScannerOffered(a) {
				rows = append(rows, [2]string{"aba trust --scanner " + id, "it's your virus scanner and you started this scan: stop alerting about its scans"})
			}
		}
		if held {
			rows = append(rows, [2]string{"aba resume " + id, "not sure: let it run again, without trusting it"})
		}
	}
	if a.Did(config.ActionIsolate) {
		rows = append(rows, [2]string{"aba release", "reconnect the " + platform.PC + " when it's safe"})
	}
	return rows
}

// InjectorNames are the programs ABA froze for having their hands in the
// browser you're using (a KeepRunning alert): "ghost.exe (pid 900)".
func InjectorNames(a *Alert) []string {
	for _, x := range a.Actions {
		if x.Action != config.ActionFreeze || !x.OK {
			continue
		}
		if rest, ok := strings.CutPrefix(x.Detail, config.InjectorFrozen); ok {
			rest, _, _ = strings.Cut(rest, "; ")
			return strings.Split(rest, ", ")
		}
	}
	return nil
}

// OtherAccess are the programs named in a browser-you're-using alert as
// also having access to the browser, left alone as usually normal
// ("Discord.exe (pid 3000)"): see the engine's injector search.
func OtherAccess(a *Alert) []string {
	var out []string
	prefix := "also has access to this " + BrowserName(a.ExeName()) + ": "
	for _, r := range a.Verdict.Reasons {
		if rest, ok := strings.CutPrefix(r, prefix); ok {
			name, _, _ := strings.Cut(strings.TrimSuffix(rest, " (usually normal: left alone)"), ", ")
			out = append(out, name) // its name and pid: the rest is English, for the reasons list
		}
	}
	return out
}

// InjectorStarters are the programs ABA froze with a copy of the browser for
// starting it, in a browser-you're-using alert ("hijacktest.exe (pid 900)").
func InjectorStarters(a *Alert) []string {
	for _, x := range a.Actions {
		if x.Action != config.ActionFreeze || !x.OK || !strings.HasPrefix(x.Detail, config.InjectorFrozen) {
			continue
		}
		for _, part := range strings.Split(x.Detail, "; ") {
			if rest, ok := strings.CutPrefix(part, config.InjectorStarters); ok {
				return strings.Split(rest, ", ")
			}
		}
	}
	return nil
}

// WatchedByName is ws with one entry per store name, in the order the names first come: two stores can share
// one (the Credential Manager's two folders), and a report said both "not here" and "watched" for it (test,
// beta.19, alert 3867). One truth per name: a part that isn't on this computer doesn't count when another
// is; all of them absent is "not here"; every present part watched is "watched", since the latest of their
// starts (watched without a break since then); any present part not watched is "not seen", with its reason.
func WatchedByName(ws []StoreWatch) []StoreWatch {
	var out []StoreWatch
	at := map[string]int{}
	for _, w := range ws {
		i, ok := at[w.Name]
		if !ok {
			at[w.Name] = len(out)
			out = append(out, w)
			continue
		}
		o := &out[i]
		switch {
		case w.Absent && !w.Watched: // (nothing there: says nothing about the rest)
		case o.Absent && !o.Watched: // (the first was absent: this part is the truth so far)
			*o = w
		case !o.Watched: // (already not seen: stays)
		case !w.Watched:
			o.Watched, o.Since, o.Why = false, w.Since, w.Why
		default:
			if w.Since.After(o.Since) {
				o.Since = w.Since
			}
		}
	}
	return out
}

const (
	BlindTitle     = "ABA's watch was partly blind for a while"
	BlindLookTitle = "ABA's watch was partly blind for a while: have a look"
)
