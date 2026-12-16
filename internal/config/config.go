// Package config defines ABA's persistent configuration, runtime state and
// secrets, and how they are read and written safely by the service (SYSTEM) and
// the elevated CLI at the same time.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Tier is how suspicious a reader is.
type Tier string

const (
	TierInfo     Tier = "info"     // known, signed software (Defender-like scanners, Copilot, Edge import…)
	TierWarn     Tier = "warn"     // plausible but unusual (runtimes, signed apps in user folders, SMB)
	TierCritical Tier = "critical" // unsigned code from user-writable folders, script hosts, LOLBins
)

var Tiers = []Tier{TierInfo, TierWarn, TierCritical}

func (t Tier) Rank() int {
	switch t {
	case TierInfo:
		return 1
	case TierWarn:
		return 2
	case TierCritical:
		return 3
	}
	return 0
}

// Action is something the service does in response to a bait read.
type Action string

const (
	ActionFreeze          Action = "freeze"           // suspend the reader + its children
	ActionBlockProgram    Action = "block-program"    // WFP block for that executable
	ActionKill            Action = "kill"             // terminate the reader tree
	ActionIsolate         Action = "isolate"          // WFP block everything (except ABA's own alerts)
	ActionDisableAdapters Action = "disable-adapters" // fallback isolation: turn adapters off
)

var AllActions = []Action{ActionFreeze, ActionBlockProgram, ActionKill, ActionIsolate, ActionDisableAdapters}

// ActionLeftRunning isn't a response you choose: it's on record when ABA
// would have frozen a program but didn't, because it's the browser you're
// using (its internet is cut instead, where that's configured).
const ActionLeftRunning Action = "left-running"

// ActionPutBack isn't a response you choose either: it's on record when ABA
// undid what a program it caught changed (a Defender exclusion it added, a
// browser protection it switched off, a file it put in a browser's
// folder: security settings). The detail says what was put back.
const ActionPutBack Action = "put-back"

// StarterBlocked starts the detail of a block-program action that cut off
// what started a browser a stealer ran its code in, not the browser itself.
const StarterBlocked = "what started it: "

// InjectorFrozen starts the detail of a freeze action that froze the program
// holding its hands in the browser you're using (the browser itself keeps
// running).
const InjectorFrozen = "the program that put its code in: "

// RemoteFrozen starts the detail of a freeze action that froze a remote
// tool someone was connected through when a bait was opened (the program
// that opened it keeps running): the engine's remotecut.go.
const RemoteFrozen = "the remote tool: "

// RemoteBlocked starts the detail of a block-program action that cut that
// remote tool's internet.
const RemoteBlocked = "the remote tool: "

// InjectorStarters starts the part of that detail that names what started
// a copy of the browser the code was put in through ("started by: ").
const InjectorStarters = "started by: "

// AlsoBlocked starts the detail of a block-program action that cut off other
// programs besides the one the alert is about (the program that put its code
// into the browser you're using, the others in a split-up sweep).
const AlsoBlocked = "also: "

// OnlyCaught starts the detail of a block-program action that cut the
// internet of the caught processes only, not of their program's file: a
// program the whole computer shares (bash, cat, powershell.exe) that a
// script ran in. The program's path follows.
const OnlyCaught = "only the processes caught: "

func (a Action) Describe() string {
	switch a {
	case ActionFreeze:
		return "Freeze the process (and its children) so it can't upload"
	case ActionBlockProgram:
		return "Block that program's internet access"
	case ActionKill:
		return "Kill the process tree"
	case ActionIsolate:
		return "Isolate the " + platform.PC + " from the network (ABA alerts still get out)"
	case ActionDisableAdapters:
		return "Disable network adapters (blunt fallback)"
	case ActionLeftRunning:
		return "Left it running: it's the browser you're using"
	case ActionPutBack:
		return "Put back what it changed"
	}
	return string(a)
}

// Presets bundle per-tier responses. Every tier always notifies.
type Preset struct {
	ID          string
	Name        string
	Description string
	Responses   map[Tier][]Action
}

var Presets = []Preset{
	{
		ID: "alert", Name: "Alert only",
		Description: "Notify you, never touch processes or the network.",
		Responses:   map[Tier][]Action{},
	},
	{
		ID: "balanced", Name: "Balanced (recommended)",
		Description: "Critical readers get frozen and cut off from the internet. Your internet stays on.",
		Responses: map[Tier][]Action{
			TierCritical: {ActionFreeze, ActionBlockProgram},
		},
	},
	{
		ID: "strict", Name: "Strict",
		Description: "Critical readers get frozen and the whole " + platform.PC + " is isolated. Suspicious ones get frozen.",
		Responses: map[Tier][]Action{
			TierWarn:     {ActionFreeze},
			TierCritical: {ActionFreeze, ActionBlockProgram, ActionIsolate},
		},
	},
}

func PresetByID(id string) (Preset, bool) {
	for _, p := range Presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// UserInfo is the protected user's identity and folders, resolved at install
// time (the service runs as SYSTEM and can't ask the shell for them).
type UserInfo struct {
	SID            string `json:"sid"`
	Name           string `json:"name"`
	Profile        string `json:"profile"`
	Desktop        string `json:"desktop"`
	Documents      string `json:"documents"`
	Downloads      string `json:"downloads"`
	LocalAppData   string `json:"localAppData"`
	RoamingAppData string `json:"roamingAppData"`
	DecoyBrowser   string `json:"decoyBrowser,omitempty"` // fake browser hosting MetaMask etc.
	// Variant makes this install's bait file names its own (see package baits).
	// Random, fixed at install time. Empty on installs from before it existed.
	Variant string `json:"variant,omitempty"`
	// Embedded is where each bait that lives inside a real app's data was put
	// (bait ID -> folder name, e.g. "Profile 23" inside Chrome's User Data).
	Embedded map[string]string `json:"embedded,omitempty"`
	// Names are bait file names that aren't this install's usual pick, because
	// a file of yours already had that name when the bait was planted (what
	// the name is for -> the name; see baits.Settle).
	Names map[string]string `json:"names,omitempty"`
}

// BaitConfig selects a bait from the catalog, or defines a custom file bait.
type BaitConfig struct {
	ID   string `json:"id"`
	Path string `json:"path,omitempty"` // custom baits only
	// Hidden: you chose to hide this bait's file from the normal file view
	// (`aba bait hide`, the app's Baits page). Only for the baits that can
	// be (baits.Spec.Hideable); ABA keeps it hidden through every repair,
	// replant and put-back. False, the default: ABA never touches the flag.
	Hidden bool `json:"hidden,omitempty"`
}

// IgnoreRule suppresses alerts for a reader. All non-empty fields must match.
type IgnoreRule struct {
	AccountID string `json:"accountId,omitempty"` // Owner of protected data. Empty for machine-wide administrator and legacy rules.
	Path      string `json:"path,omitempty"`      // glob on full image path, case-insensitive ('*' matches within a segment, '**' across)
	Signer    string `json:"signer,omitempty"`    // substring of the Authenticode signer, case-insensitive
	// SHA256 pins the exact file (used for unsigned programs, whose path alone
	// could be reused by anything dropped there later).
	SHA256 string `json:"sha256,omitempty"`
	// CommandLine pins a script host / runtime to one exact command line, so
	// trusting `python.exe my_tool.py` doesn't trust every Python script.
	CommandLine string `json:"commandLine,omitempty"`
	// Dir pins such a command to the folder it runs in (Linux, for a backup
	// trusted with every bait: `tar czf b.tgz .` packs whatever folder it's
	// run in).
	Dir string `json:"dir,omitempty"`
	// Baits limits the rule to these bait IDs (empty: all baits). Trusting an
	// app from an alert covers only what it was seen reading, so code injected
	// into it that goes after other baits still gets caught.
	Baits []string `json:"baits,omitempty"`
	// Tricks: the rule also covers reads that look like evasion (an open that
	// refuses to be paused, a read through a hard link), for the rare backup or
	// security tool that really works that way. Only an administrator's
	// `aba ignore add --allow-tricks` sets it; trusting an alert never does.
	Tricks bool `json:"tricks,omitempty"`
	// Starter pins a copy or archive tool's exact command (CommandLine) to
	// what started it: your own backup script, or the system's scheduler
	// that runs your timer or task (StarterSHA256: that exact file, for a
	// script or a program nobody vouches for). The same command started by
	// anything else, or by the script changed since, isn't covered. "It's
	// mine" on a backup sets it (trust.Rule).
	Starter       string `json:"starter,omitempty"`
	StarterSHA256 string `json:"starterSha256,omitempty"`
	// StarterCommand is the starter's own command line as it was started
	// (a script's arguments: backup.ps1 -Dest D:\b), "" when ABA couldn't
	// see it. A tool that had finished before ABA saw its command is
	// covered only when its starter was started this same way (a script
	// that takes where to copy as an argument is the same file with a
	// different effect); never when this wasn't known.
	StarterCommand string `json:"starterCommand,omitempty"`
	// The observed disk, share or network endpoint for this backup.
	Dest *BackupDest `json:"dest,omitempty"`
	// Hosts: where the backup's run that you allowed connected, as ABA's
	// network record saw it (HostsKnown: the record could say; none is
	// "none"). For a tool whose command ABA didn't see, or one whose
	// destination lives in its own settings (rclone, restic, borg,
	// duplicity), a run that connects anywhere else isn't covered.
	Hosts      []string `json:"hosts,omitempty"`
	HostsKnown bool     `json:"hostsKnown,omitempty"`
	// Run: no longer made or read (rules saved before keep it). The rest of
	// a run "It's mine" was said about is the engine's to keep quiet, by
	// what that run does next (engine/answered.go, State.LetRun).
	Run *RunMark `json:"run,omitempty"`
	// Folders: the rule covers every bait in these folders too (the ones
	// the backup's own command names, where it found the baits), not only
	// those in Baits: a backup goes through all of them, one at a time.
	Folders []string `json:"folders,omitempty"`
	Note    string   `json:"note,omitempty"`

	// Script is the script file a script host ran when "It's mine" was
	// said (sh, python, node, PowerShell -File, cmd /c x.bat…), its links
	// followed; ScriptSHA256 its fingerprint then. The rule covers that
	// host only while it runs that very file, unchanged: edited, it is a
	// new script (one alert says so); unreadable, it is never taken for
	// unchanged. Rules made before this existed have neither: the service
	// pins them the first time it can (see classify.Classifier.Pin).
	Script       string `json:"script,omitempty"`
	ScriptSHA256 string `json:"scriptSha256,omitempty"`
	// PathPins (Linux) are the programs a folder of yours on PATH put
	// before a system program of the same name when "It's mine" was said
	// (pyenv's or conda's python3, nvm's node), each as it was then. A
	// rule pinned to a command still covers it while every such program
	// is one of these, unchanged; one added or changed since is not what
	// you said was yours. None (older rules): any such program refuses.
	PathPins []PathPin `json:"pathPins,omitempty"`
	// Scanner: "This is my scanner". The program (Path, exactly, and
	// Signer: its Apple team as "(TEAMID)", its exact verified publisher,
	// or its package; a rule without a Signer covers nothing) may read
	// every bait during a scan, and nothing more: never a write, a delete
	// or any use of the network, and never a run that did one of those,
	// was started by something ABA doesn't vouch for, has code slipped
	// into it, or is steered from outside (classify's scanner.go, engine's
	// scannerpass.go). Never a name, never a path alone.
	Scanner bool `json:"scanner,omitempty"`
}

// RealDataBait is the bait ID reads of your real data are filed under, with
// "Protect my real data" on (see the engine's realread.go): a rule from
// such an alert covers the program for all your real data, and no bait.
const RealDataBait = "real-data"

// CoversBait reports whether the rule applies to bait id.
func (r IgnoreRule) CoversBait(id string) bool {
	if r.AccountID != "" {
		id = CatalogBaitID(id)
	}
	if len(r.Baits) == 0 {
		return true
	}
	for _, b := range r.Baits {
		if strings.EqualFold(b, id) {
			return true
		}
	}
	return false
}

// ID names the rule for `aba ignore remove <id>` and the app: the first 12
// hex digits of a hash of everything it matches on (not its note). Unlike
// the number `aba ignore list` shows, it can't come to mean another rule
// when one before it is removed.
func (r IgnoreRule) ID() string {
	bs := make([]string, len(r.Baits))
	for i, b := range r.Baits {
		bs[i] = strings.ToLower(b)
	}
	sort.Strings(bs)
	key := r.identityText(r.Path) + "\x00" + strings.ToLower(r.Signer+"\x00"+r.SHA256) + "\x00" + r.identityText(r.CommandLine) + "\x00" + r.Dir + "\x00" + strings.Join(bs, ",") + "\x00" + fmt.Sprint(r.Tricks)
	if r.Starter != "" || len(r.Folders) > 0 {
		// (Only then: the IDs of the rules made before these existed stay.)
		key += "\x00" + r.identityText(r.Starter) + "\x00" + strings.ToLower(r.StarterSHA256) + "\x00" + r.identityText(strings.Join(r.Folders, "\x00"))
	}
	if r.StarterCommand != "" {
		key += "\x00" + r.identityText(r.StarterCommand)
	}
	if r.Script != "" || r.ScriptSHA256 != "" {
		key += "\x00script\x00" + r.identityText(r.Script) + "\x00" + strings.ToLower(r.ScriptSHA256)
	}
	if r.AccountID != "" {
		key += "\x00account\x00" + r.AccountID
	}
	if r.Dest != nil {
		key += "\x00dest\x00" + r.Dest.identity()
	}
	if r.HostsKnown {
		key += "\x00hosts\x00" + r.hostIdentity()
	}
	if r.Scanner {
		key += "\x00scanner"
	}
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:6])
}

// SameProgram reports whether two rules describe the same program (they may
// cover different baits).
func (r IgnoreRule) SameProgram(o IgnoreRule) bool {
	return r.Dest.identity() == o.Dest.identity() && r.AccountID == o.AccountID && r.identityText(r.Path) == o.identityText(o.Path) && r.hostIdentity() == o.hostIdentity() && strings.EqualFold(r.Signer, o.Signer) &&
		strings.EqualFold(r.SHA256, o.SHA256) && r.identityText(r.CommandLine) == o.identityText(o.CommandLine) && r.Dir == o.Dir &&
		r.identityText(r.Starter) == o.identityText(o.Starter) && strings.EqualFold(r.StarterSHA256, o.StarterSHA256) &&
		r.identityText(r.StarterCommand) == o.identityText(o.StarterCommand) &&
		r.identityText(r.Script) == o.identityText(o.Script) && strings.EqualFold(r.ScriptSHA256, o.ScriptSHA256) && r.Scanner == o.Scanner
}

// Repins reports whether o is r's program with its script pinned anew: the
// same rule but for the script's fingerprint (an edited script you said was
// yours again), or r is from before scripts were pinned. o then replaces
// r's script, not adds a rule beside it.
func (r IgnoreRule) Repins(o IgnoreRule) bool {
	if o.ScriptSHA256 == "" || r.SameProgram(o) {
		return false
	}
	// A different script reached by the same command (e.g. a retargeted
	// link) does not inherit the earlier script's trusted baits.
	if r.ScriptSHA256 != "" && r.identityText(r.Script) != o.identityText(o.Script) {
		return false
	}
	a, b := r, o
	a.Script, a.ScriptSHA256, b.Script, b.ScriptSHA256 = "", "", "", ""
	return a.SameProgram(b)
}

// RunMark is one run of a program: its process number and when it
// started (procinfo.CreateTime's unit).
type RunMark struct {
	PID   uint32 `json:"pid"`
	Start int64  `json:"start"`
}

// SentElsewhere is the first of hosts (where a run of the backup connected)
// that the run you allowed didn't connect to: "" when none, or when the
// rule doesn't know where that run connected.
func (r IgnoreRule) SentElsewhere(hosts []string) string {
	if !r.HostsKnown {
		return ""
	}
	for _, h := range hosts {
		known := false
		for _, k := range r.Hosts {
			known = known || strings.EqualFold(h, k)
		}
		if !known {
			return h
		}
	}
	return ""
}

// InFolders reports whether path is inside one of the rule's Folders.
func (r IgnoreRule) InFolders(path string) bool {
	if path == "" {
		return false
	}
	for _, f := range r.Folders {
		if f != "" && paths.Under(path, f) {
			return true
		}
	}
	return false
}

type Config struct {
	// AccountsOff names explicit exceptions. New local profiles are covered
	// automatically unless an administrator has switched them off.
	AccountsOff map[string]bool `json:"accountsOff,omitempty"`

	Version   int               `json:"version"`
	User      UserInfo          `json:"user"`
	Baits     []BaitConfig      `json:"baits"`
	Preset    string            `json:"preset"`
	Responses map[Tier][]Action `json:"responses"`
	// RuleOverrides holds only explicit per-app choices. Absent entries follow the preset.
	RuleOverrides     map[string]string `json:"ruleOverrides,omitempty"`
	Ignore            []IgnoreRule      `json:"ignore"`
	TimedTrust        []TimedTrust      `json:"-"` // separate, never restored from settings
	DeliveryThreshold Tier              `json:"phoneMinTier"`
	CleanRecent       bool              `json:"cleanRecent"`
	BeaconEnabled     bool              `json:"canaryEnabled"`
	InstantFreeze     bool              `json:"instantFreeze"` // freeze readers mid-open, before they read (oplocks)
	AutoUpdate        bool              `json:"autoUpdate"`    // install signed releases automatically (config v2+)
	// StallWatch: the outside stall watch runs (`aba diagnose stalls on`;
	// package stallwatch). Off unless asked for: testers switch it on.
	StallWatch bool `json:"stallWatch,omitempty"`
	// UpdateChannel is "beta" to also take pre-releases (betas), a few days
	// before everyone else; "" (or "stable") for releases only. Both are
	// signed and checked the same way (package update, docs/beta.md).
	UpdateChannel string         `json:"updateChannel,omitempty"`
	InstalledAt   time.Time      `json:"installedAt"`
	Extra         map[string]any `json:"extra,omitempty"`

	// StrictCheckOwed: this PC was in learning mode (Strict only alerting
	// on suspicious programs for a few days) when the update that removed
	// learning mode arrived. The app shows the Strict check once (which of
	// the programs ABA warned about it would now freeze), and `aba status`
	// points to `aba preset --review`, until one of them clears it.
	StrictCheckOwed bool `json:"strictCheckOwed,omitempty"`
	// fromLearning: the file still had learningUntil (see FromLearningMode).
	fromLearning bool

	// Retain saved preferences when updating a configuration in place.
	AddressDecoy bool `json:"clipboardBait,omitempty"`

	PoolLogin bool `json:"minerTrap,omitempty"`
	// Experiments are switches for experiments: off unless switched on,
	// each one in the test before it ships (`aba experiment`).
	Experiments Experiments `json:"experiments,omitzero"`

	NoHiddenDesktop bool `json:"noHiddenDesktop,omitempty"`
	// NoRemoteCut: a bait opened while someone is connected from outside
	// through a remote tool is still a loud alert, but the remote session
	// is left as it is (for people who remote into their own computer).

	NoRemoteCut    bool            `json:"noRemoteCut,omitempty"`
	DNSPolicy      json.RawMessage `json:"netShield,omitempty"`
	HoneyHostsFile bool            `json:"honeyHostsFile,omitempty"`

	Snapshots json.RawMessage `json:"undo,omitempty"`

	// NoRecorder switches the flight recorder off (package recorder): ABA
	// then doesn't note who opens your real passwords, cookies and keys, and
	// after a catch can't say whether the program had been at them. On
	// unless switched off.
	NoRecorder bool `json:"noRecorder,omitempty"`
	// "Protect my real data" (see docs/real-data-guard.md) has three
	// levels (RealDataLevel). The standard one is on unless switched off
	// (NoRealData): a program the bait rules would freeze is frozen when it
	// reads the real passwords, cookies, wallets or logins of two or more
	// of your apps in a short time, the way stealers go through them.
	// RealDataGuard is the stricter level, off unless switched on: every
	// such program is frozen at its first read of your real data, as if it
	// had read a bait. Both use the flight recorder's watch on those
	// files, which is kept on for them.
	RealDataGuard bool `json:"realDataGuard,omitempty"`
	NoRealData    bool `json:"noRealData,omitempty"`
	// NoFastRealWatch switches off the fast watch (Windows): "Protect my
	// real data" then hears of reads only through the Security log, about a
	// second later, instead of through event tracing as well
	// (docs/test-runs/2026-12-10-realdata-fast.md). On unless switched off
	// (`the fast watch setting`, the app's switch). The old hidden switch
	// ("fastRealWatch", off unless set) is gone: a config that has it is on.
	NoFastRealWatch bool `json:"noFastRealWatch,omitempty"`

	NoMemoryImage bool `json:"noMemoryImage,omitempty"`

	DigestSummary    bool      `json:"weeklySummary,omitempty"`
	DigestOnlyReview bool      `json:"weeklyOnlyReview,omitempty"`
	DigestSince      time.Time `json:"weeklySince,omitzero"`

	QuietCheck bool `json:"quietCheck,omitempty"`
	QuietFor   int  `json:"quietFor,omitempty"`

	// IconOff takes ABA out of the taskbar's corner (Windows: the
	// notification area, see docs/tray.md). The icon is there unless
	// switched off: a first install and an update from before it both get
	// it, since a config without the field has it on.
	IconOff bool `json:"trayOff,omitempty"`
	// OpenAtStartup opens ABA's window as someone signs in to Windows (the
	// usual way: Windows asks for administrator rights). Off unless
	// switched on.
	OpenAtStartup bool `json:"openAtStartup,omitempty"`
	// NoAgentTrust stops trusting AI coding agents (Claude Code, Codex,
	// Cursor…; see classify's agents.go): they and the shells and tools they
	// start are judged like any other program. Trusted unless switched off.
	NoAgentTrust bool `json:"noAgentTrust,omitempty"`

	// Privacy is the privacy alerts: each one off unless
	// switched on.
	Privacy PrivacyAlerts `json:"privacy,omitzero"`

	Activity Activity `json:"activity,omitzero"`
	// Blocklist is what the person said "Not mine" to:
	// any bait touch by one of these programs is frozen at once, whatever
	// it is signed by and whatever ignore rule would have let it through
	// (see classify's Classifier.Blocked). An entry pinned to a file is
	// also never let run: it's ended whenever it starts (blocked programs,
	// BlockEntry.NeverRuns).
	Blocklist []BlockEntry `json:"blocklist,omitempty"`
	// Untrusted is the folders the person marked untrusted (package
	// untrusted, docs/untrusted-folders.md): every program that runs from
	// one, and everything it starts, gets no benefit of the doubt (any
	// bait touch, a read of real data, a new autostart entry… is frozen
	// at once, whatever signs it or trusts it), and no internet unless
	// allowed for its folder.
	Untrusted []UntrustedFolder `json:"untrusted,omitempty"`
}

// UntrustedFolder is one folder marked untrusted.
type UntrustedFolder struct {
	// Path is the folder as the person chose it (cleaned). Real is where
	// it really is, when that's another path (links, junctions, short
	// names, a substituted drive resolved): both count.
	Path string `json:"path"`
	Real string `json:"real,omitempty"`
	// Internet: its programs may go online. Blocked unless allowed.
	Internet bool      `json:"internet,omitempty"`
	Added    time.Time `json:"added,omitzero"`
}

// Forms are the paths the folder goes by (Path, and Real when it differs).
func (u UntrustedFolder) Forms() []string {
	if u.Real == "" || u.Real == u.Path {
		return []string{u.Path}
	}
	return []string{u.Path, u.Real}
}

// UntrustedIndex is the index of the marked folder with this path (as
// chosen, or as it really is), -1 if none.
func (c *Config) UntrustedIndex(path string) int {
	for i, u := range c.Untrusted {
		for _, f := range u.Forms() {
			if paths.Same(f, path) {
				return i
			}
		}
	}
	return -1
}

type PrivacyAlerts struct {
	Camera  bool `json:"camera,omitempty"`
	Mic     bool `json:"mic,omitempty"`
	Remote  bool `json:"remote,omitempty"`
	Network bool `json:"network,omitempty"`
	// Startup: something new added itself to what starts by itself
	// (startup entries; the Startup screen).
	Startup bool `json:"startup,omitempty"`
	// Extension: a browser add-on was forced on by a policy (package
	// autostart, forced.go). On unless switched off (also for someone
	// updating: a config without it keeps Default's): it's rare on a home
	// computer and serious when it happens. Never omitted, so "off" stays off.
	Extension  bool `json:"extension"`
	StoppedOff bool `json:"stoppedOff,omitempty"`
}

// BlockEntry is one program on ABA's blocklist. Unsigned programs are
// pinned to the exact file (SHA256): anything else dropped at the same
// path later isn't on it. A signed one that isn't installed the normal
// way is pinned to its path and publisher. A normal program (signed by its
// publisher, installed properly) is never blocked for good: it's on high
// alert until Until, because "Not mine" on it means something ran inside
// it, not that it is malware.
type BlockEntry struct {
	Path   string `json:"path,omitempty"`   // exact path (case-insensitive where the system's file names are); "" with SHA256: any path
	SHA256 string `json:"sha256,omitempty"` // the exact file
	// Size is that file's size, when it was known for sure with SHA256 (0:
	// not known). Programs of another size are never that file, so they
	// needn't be fingerprinted when they start.
	Size   int64  `json:"size,omitempty"`
	Signer string `json:"signer,omitempty"` // with Path: the publisher it must be signed by to match ("" any)
	// Until: high alert ends then (zero: blocked until the person undoes it).
	Until time.Time `json:"until,omitzero"`
	// Watch: alert loudly, never freeze: a part of the system that must
	// never be frozen (see classify's ProtectedProcess).
	Watch   bool      `json:"watch,omitempty"`
	AlertID string    `json:"alertId"` // the alert "Not mine" was said on
	Since   time.Time `json:"since"`
	Name    string    `json:"name,omitempty"` // the program's file name, for showing
	// Script narrows a high alert on a normal program that someone's file
	// ran in or ran (bash or cat that ~/Downloads/grab.sh used): it applies
	// only when the program runs for that file again: the file's name, or
	// its folder, in the command line of the program or of what started
	// it, or the program running under the same processes as then
	// (Chain). Your own cat, typed at a terminal, is judged as usual. ""
	// (older entries, and a program nothing ran in): whenever it touches a
	// bait.
	Script string      `json:"script,omitempty"`
	Chain  []ChainProc `json:"chain,omitempty"`
}

// ChainProc is a process, told from a later one with its PID by when it
// started (procinfo's create time).
type ChainProc struct {
	PID   uint32 `json:"pid"`
	Start int64  `json:"start"`
}

// HighAlert reports whether the entry is a time-limited high alert (a
// normal program), not a block.
func (b BlockEntry) HighAlert() bool { return !b.Until.IsZero() }

// DisputeOn is what "Not mine" was pressed on, as the person saw it: the
// script that ran in the program (grab.sh), else the program's file name.
func (b BlockEntry) DisputeOn() string {
	switch {
	case b.Script != "":
		return baseAny(b.Script)
	case b.Name != "":
		return b.Name
	case b.Path != "":
		return baseAny(b.Path)
	}
	return "it"
}

// baseAny is a path's last part, with either slash (a Windows path read on
// any system).
func baseAny(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 && i < len(p)-1 {
		return p[i+1:]
	}
	return p
}

// Reason is why a program on the list is caught, in plain words: when
// "Not mine" was pressed and on what ("on high alert since you pressed Not
// mine on grab.sh on Dec 9 at 18:12 (until Dec 16, 18:12)"). Never the
// alert's number: people don't know their alerts by it.
func (b BlockEntry) Reason() string {
	when := ""
	if !b.Since.IsZero() {
		when = " on " + b.Since.Local().Format("Jan 2 at 15:04")
	}
	if b.HighAlert() {
		return "on high alert since you pressed Not mine on " + b.DisputeOn() + when + " (until " + b.Until.Local().Format("Jan 2, 15:04") + ")"
	}
	return "on ABA's blocklist since you pressed Not mine on " + b.DisputeOn() + when
}

// NeverRuns reports whether the entry's program is ended whenever it
// starts: a block for good pinned to the exact file.
// High alerts, the system's own programs (Watch) and entries pinned only to
// a path are judged at the baits only.
func (b BlockEntry) NeverRuns() bool { return b.SHA256 != "" && b.Until.IsZero() && !b.Watch }

// Active reports whether the entry applies at now.
func (b BlockEntry) Active(now time.Time) bool { return b.Until.IsZero() || now.Before(b.Until) }

// ActiveBlocklist is the blocklist without high alerts that are over.
func (c *Config) ActiveBlocklist(now time.Time) []BlockEntry {
	var out []BlockEntry
	for _, b := range c.Blocklist {
		if b.Active(now) {
			out = append(out, b)
		}
	}
	return out
}

type Activity struct {
	On bool `json:"on,omitempty"`
	// Days is how long its history is kept (ActivityDays; 0: the default).
	Days int `json:"days,omitempty"`
	// OnSince: when it was last switched on.
	OnSince time.Time `json:"onSince,omitzero"`
}

// ActivityDays are the history lengths offered; the first is the default
// (recommended).
var ActivityDays = []int{7, 1, 3, 14, 30}

// Keep is how many days of history are kept.
func (a Activity) Keep() int { return pick(a.Days, ActivityDays) }

// Levels of "Protect my real data" (Config.RealDataLevel).
const (
	RealDataOff      = "off"
	RealDataStandard = "standard" // the default: two or more apps' secrets in a short time
	RealDataEvery    = "every"    // every read (the stricter level)
)

// RealDataLevel is how "Protect my real data" is set: off, standard (unless
// switched off) or every read.
func (c *Config) RealDataLevel() string {
	switch {
	case c == nil || c.NoRealData:
		return RealDataOff
	case c.RealDataGuard:
		return RealDataEvery
	}
	return RealDataStandard
}

// SetRealDataLevel sets "Protect my real data" to level (RealDataOff…);
// false for a level that isn't one.
func (c *Config) SetRealDataLevel(level string) bool {
	switch level {
	case RealDataOff:
		c.NoRealData, c.RealDataGuard = true, false
	case RealDataStandard:
		c.NoRealData, c.RealDataGuard = false, false
	case RealDataEvery:
		c.NoRealData, c.RealDataGuard = false, true
	default:
		return false
	}
	return true
}

// IconOn reports whether ABA shows in the taskbar's corner (see IconOff).
func (c *Config) IconOn() bool { return c != nil && !c.IconOff }

// CurrentConfigVersion 2 added AutoUpdate. Configs written by v1 have no
// opinion on updates, so they load with AutoUpdate=false and setup asks.
// Version 3 added baits inside real browsers (see baits.Spec.Since): setup
// offers those to installs that were configured before they existed.
// Version 4 added the Firefox profile bait on Windows and macOS, and saved git
// passwords on Windows.

// Version 8 added the game baits (Steam, Roblox, Minecraft, Lunar Client,
// OBS, Riot Client, Epic Games, Opera GX): setup offers them to installs
// configured before.
// Version 9 added the Discord test builds' decoys (Discord PTB and Canary),
// the first-in-line fake profiles inside Chrome, Edge and Brave, and the
// Amigo browser decoy (Windows): setup offers them the same way.
// Version 10 added the stores remote-access trojans' password modules go
// for (WinSCP, mRemoteNG, Remmina, Cyberduck, OpenVPN and Tunnelblick
// profiles, a saved .rdp file, KeePass on macOS; Thunderbird and Bitwarden
// offered, off by default): setup offers the default ones the same way.
const CurrentConfigVersion = 10

func pick(v int, choices []int) int {
	for _, c := range choices {
		if v == c {
			return v
		}
	}
	return choices[0]
}

func Default() *Config {
	p, _ := PresetByID("balanced")
	return &Config{
		Version:           CurrentConfigVersion,
		AutoUpdate:        true,
		Preset:            p.ID,
		Responses:         cloneResponses(p.Responses),
		DeliveryThreshold: TierWarn,
		CleanRecent:       true,
		InstantFreeze:     true,
		Privacy:           PrivacyAlerts{Extension: true},
	}
}

func cloneResponses(in map[Tier][]Action) map[Tier][]Action {
	out := map[Tier][]Action{}
	for k, v := range in {
		out[k] = append([]Action(nil), v...)
	}
	return out
}

// ApplyPreset replaces the responses with a preset's.
func (c *Config) ApplyPreset(id string) error {
	p, ok := PresetByID(id)
	if !ok {
		return fmt.Errorf("unknown preset %q", id)
	}
	c.Preset = p.ID
	c.Responses = cloneResponses(p.Responses)
	return nil
}

// ActionsFor returns the configured actions for a tier.
func (c *Config) ActionsFor(t Tier) []Action {
	return c.Responses[t]
}

// ActsBelowCritical reports whether readers below critical get more than an
// alert (Strict, or a custom setup like it).
func (c *Config) ActsBelowCritical() bool {
	for t, acts := range c.Responses {
		if t != TierCritical && len(acts) > 0 {
			return true
		}
	}
	return false
}

// FromLearningMode reports whether the file this was loaded from still had
// learning mode's end date (learning mode was removed in 0.13): saving it
// drops the date.
func (c *Config) FromLearningMode() bool { return c.fromLearning }

func Has(actions []Action, a Action) bool {
	for _, x := range actions {
		if x == a {
			return true
		}
	}
	return false
}

func (c *Config) PresetName() string {
	if p, ok := PresetByID(c.Preset); ok {
		return p.Name
	}
	return "Custom"
}

// SortedIgnore returns ignore rules in a stable order for display.
func (c *Config) SortedIgnore() []IgnoreRule {
	out := append([]IgnoreRule(nil), c.Ignore...)
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path) })
	return out
}

// timeNow is time.Now (tests move it).
var timeNow = time.Now

func LoadConfig() (*Config, error) {
	c, err := loadConfigFrom(paths.ConfigFile())
	if err == nil {
		c.TimedTrust = loadTimedTrust(timedDir())
	}
	return c, err
}

func loadConfigFrom(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInstalled
		}
		return nil, err
	}
	c := Default()
	c.AutoUpdate = false // never switch updates on for a config that didn't choose them
	// The responses are the file's own when it has them: decoded over the
	// defaults, a map is merged into, not replaced, so "Alert only"'s empty
	// list came back with Balanced's freeze + internet cut for critical
	// readers. Only a file that doesn't say keeps the default preset's.
	defaults := c.Responses
	c.Responses = nil
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	if c.Responses == nil {
		var has struct {
			Responses json.RawMessage `json:"responses"`
		}
		if json.Unmarshal(b, &has) == nil && len(has.Responses) == 0 {
			c.Responses = defaults // not in the file at all
		} else {
			c.Responses = map[Tier][]Action{} // "responses": null
		}
	}
	// Learning mode was removed: its end date is read once and dropped on
	// the next save. Still on with a response below critical (Strict): the
	// Strict check is owed, so its freezes don't come as a surprise.
	var old struct {
		LearningUntil time.Time `json:"learningUntil"`
	}
	if json.Unmarshal(b, &old) == nil && !old.LearningUntil.IsZero() {
		c.fromLearning = true
		if timeNow().Before(old.LearningUntil) && c.ActsBelowCritical() {
			c.StrictCheckOwed = true
		}
	}
	return c, nil
}

// All config writers share this lock with review decisions. It is separate
// from the state lock so a service operation may save settings under that lock.
func SaveConfig(c *Config) error {
	unlock, err := lockConfig()
	if err != nil {
		return err
	}
	defer unlock()
	return saveConfig(c)
}

// CreateConfig is for first setup. A second installer may have finished
// while this one was preparing the settings. Never replace its choices.
func CreateConfig(c *Config) error {
	unlock, err := lockConfig()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := LoadProtectionConfig(); err == nil {
		return errors.New("ABA was installed during setup. Review the current protection level in the ABA app under Settings > Protection")
	} else if !errors.Is(err, ErrNotInstalled) {
		return err
	}
	return saveConfig(c)
}

// UpdateProtection validates a review against freshly loaded settings and
// commits the whole decision with one atomic replacement.
func UpdateProtection(edit func(*Config) error) error {
	unlock, err := lockConfig()
	if err != nil {
		return err
	}
	defer unlock()
	c, err := LoadProtectionConfig()
	if err != nil {
		return err
	}
	if err := edit(c); err != nil {
		return err
	}
	return saveConfig(c)
}

func saveConfig(c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	// The seal first (seal.go): config.json as ABA writes it.
	return defaultSealer().saveConfig(b, writeFileAtomic)
}

var ErrNotInstalled = errors.New("ABA is not installed (run `aba install`)")

// ErrNothingToCut is a program cut off the internet that nothing was running
// (a Mac cuts the processes running the file, not the file itself, and it
// had already finished): no cut to record, claim or undo.
var ErrNothingToCut = errors.New("nothing of it was running: nothing to cut off")

// writeJSONAtomic writes v to path via a temp file + rename so readers never
// see a half-written file.
func writeJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b)
}

// WriteDataFile writes b to path (a file in ABA's own data folder) via a
// temp file and a rename, readable by its owner only.
func WriteDataFile(path string, b []byte) error { return writeFileAtomic(path, b) }

func writeFileAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	// On disk before the rename: without it, a power cut right after can
	// leave the renamed file full of zeros (seen on Windows: the service
	// then wouldn't start, "parse state: invalid character '\x00'").
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Verb is the bare action ("freeze it"), for "Couldn't …" messages.
func (a Action) Verb() string {
	switch a {
	case ActionFreeze:
		return "freeze it"
	case ActionBlockProgram:
		return "cut its internet"
	case ActionKill:
		return "kill it"
	case ActionIsolate:
		return "isolate this " + platform.PC
	case ActionDisableAdapters:
		return "turn off the network adapters"
	case ActionLeftRunning:
		return "leave it running"
	case ActionPutBack:
		return "put back what it changed"
	}
	return string(a)
}

// Processes is "1 process" or "3 processes".
func Processes(n int) string {
	if n == 1 {
		return "1 process"
	}
	return fmt.Sprintf("%d processes", n)
}

// oldProcesses is how the engine counted before it said "1 process" / "2
// processes" (alerts saved then still say it).
var oldProcesses = regexp.MustCompile(`\b(\d+) process\(es\)`)

// Done describes a completed action in plain words, e.g. "Froze it and 2
// processes it started".
func (a Action) Done(detail string) string {
	switch a {
	case ActionFreeze:
		detail = oldProcesses.ReplaceAllStringFunc(detail, func(m string) string {
			n, _ := strconv.Atoi(oldProcesses.FindStringSubmatch(m)[1])
			return Processes(n)
		})
		if rest, ok := strings.CutPrefix(detail, InjectorFrozen); ok {
			names, more, _ := strings.Cut(rest, "; ")
			if more != "" {
				return "Froze the program that put its code in: " + names + " (" + more + ")"
			}
			return "Froze the program that put its code in: " + names
		}
		if rest, ok := strings.CutPrefix(detail, RemoteFrozen); ok {
			names, _, _ := strings.Cut(rest, "; ")
			return "Froze the remote tool: " + names
		}
		if i := strings.Index(detail, " frozen: "); i >= 0 {
			return "Froze " + detail[i+len(" frozen: "):] // what exactly, in the engine's words
		}
		n := 0
		fmt.Sscanf(detail, "%d", &n)
		if _, with, ok := strings.Cut(detail, "; with it: "); ok {
			// The engine names what it froze besides the program's own
			// tree (what started it, a helper): those aren't "processes it
			// started", so they're named, and only the rest are counted.
			s := "Froze it"
			if kids := n - 1 - strings.Count(with, "(pid "); kids > 0 {
				s += " and " + Processes(kids) + " it started"
			}
			return s + "; with it: " + with
		}
		if n > 1 {
			return "Froze it and " + Processes(n-1) + " it started"
		}
		return "Froze it"
	case ActionBlockProgram:
		if rest, ok := strings.CutPrefix(detail, StarterBlocked); ok {
			var names []string
			for _, p := range strings.Split(rest, ", ") {
				if i := strings.LastIndexAny(p, `\/`); i >= 0 {
					p = p[i+1:]
				}
				names = append(names, p)
			}
			return "Cut the internet of what started it (" + strings.Join(names, ", ") + ")"
		}
		if rest, ok := strings.CutPrefix(detail, RemoteBlocked); ok {
			var names []string
			for _, p := range strings.Split(rest, ", ") {
				if i := strings.LastIndexAny(p, `\/`); i >= 0 {
					p = p[i+1:]
				}
				if p != "" {
					names = append(names, p)
				}
			}
			if len(names) == 0 {
				return "Cut the remote tool's internet"
			}
			return "Cut the internet of the remote tool (" + strings.Join(names, ", ") + ")"
		}
		if rest, ok := strings.CutPrefix(detail, AlsoBlocked); ok {
			var names []string
			for _, p := range strings.Split(rest, ", ") {
				if i := strings.LastIndexAny(p, `\/`); i >= 0 {
					p = p[i+1:]
				}
				names = append(names, p)
			}
			return "Also cut the internet of " + strings.Join(names, ", ")
		}
		if rest, ok := strings.CutPrefix(detail, OnlyCaught); ok {
			if i := strings.LastIndexAny(rest, `\/`); i >= 0 {
				rest = rest[i+1:]
			}
			return "Cut the internet of the processes it caught (not of every " + rest + ")"
		}
		return "Cut its internet"
	case ActionKill:
		return "Killed it"
	case ActionIsolate:
		return "Isolated this " + platform.PC + " from the network (ABA's own alerts still get out)"
	case ActionDisableAdapters:
		if detail != "" {
			return "Turned off network adapters: " + detail
		}
		return "Turned off network adapters"
	case ActionLeftRunning:
		if detail != "" {
			return "Left it running: " + detail
		}
		return "Left it running: it's the browser you're using"
	case ActionPutBack:
		if detail != "" {
			return "Put it back: " + detail
		}
		return "Put back what it changed"
	}
	return string(a)
}

// Experiments are the experimental switches (`aba experiment`), all off
// unless switched on.
type Experiments struct {
	// DiscordInnerBait plants a bait inside the real Discord's own login
	// folder (Local Storage/leveldb) of each Discord app each protected
	// person has, named to list before Discord's own files: a token grabber
	// that reads the folder in order opens it first (see baits/inner.go).
	DiscordInnerBait bool `json:"discordInnerBait,omitempty"`
}

// PathPin is one program a PATH folder held, as it was (see
// IgnoreRule.PathPins): its path, and what tells that file from another
// at that path (as safefile.Stamp: its identity, device and inode; its
// size; when it last changed in any way). For a link, Target is the same
// for the file the link leads to ("dev:ino:size:changed"; "" for a file
// that isn't a link: a pin without it for what is now a link differs).
type PathPin struct {
	Path    string `json:"path"`
	ID      string `json:"id"`
	Size    int64  `json:"size"`
	Changed int64  `json:"changed"`
	Target  string `json:"target,omitempty"`
}
