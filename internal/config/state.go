package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// State is runtime state owned by the service, also updated by the elevated
// CLI (release/kill/resume). Always modify it through UpdateState.
type State struct {
	TrapTests    map[string]TrapTest `json:"trapTests,omitempty"`
	FolderRecord json.RawMessage     `json:"folderCheck,omitempty"`

	Verification map[string]ProtectionTest `json:"verification,omitempty"` // keyed by service version
	TestStarted  time.Time                 `json:"testStarted,omitzero"`   // shared by file, clipboard and miner tests

	Accounts map[string]Account `json:"accounts,omitempty"`

	RealCoverage *RealCoverage `json:"realCoverage,omitempty"` // private, last completed recorder check

	ProtectionEvents []ProtectionEvent     `json:"protectionEvents,omitempty"`
	Baits            map[string]*BaitState `json:"baits"`
	AuditOriginal    *uint32               `json:"auditOriginal,omitempty"` // File System audit flags before install
	// RegistryAuditOriginal: the Registry audit flags before the Defender
	// watch turned success auditing on (Windows), for uninstall.
	RegistryAuditOriginal *uint32          `json:"registryAuditOriginal,omitempty"`
	Bookmark              string           `json:"bookmark,omitempty"` // event log position
	Isolation             *Isolation       `json:"isolation,omitempty"`
	Blocked               []BlockedProgram `json:"blocked,omitempty"`
	Frozen                []FrozenProcess  `json:"frozen,omitempty"`
	// Upkeep: bait upkeep the command line asked the service for (aba bait
	// add, remove, rename, replant): the service does it itself, so ABA's
	// own program never opens a bait as any process but the service's.
	Upkeep []UpkeepAsk `json:"upkeep,omitempty"`
	// Pending: processes frozen while ABA still decides about them (a long
	// signature check), no alert yet. A service that stops meanwhile lets
	// them go when it starts again (no verdict, nothing to hold them for).
	Pending          []FrozenProcess     `json:"pending,omitempty"`
	DisabledAdapters []string            `json:"disabledAdapters,omitempty"`
	DialCache        map[string][]string `json:"dialCache,omitempty"` // host -> IPs, for alerts while isolated
	Heartbeat        time.Time           `json:"heartbeat"`
	ServiceVersion   string              `json:"serviceVersion,omitempty"`
	// ServiceStarted is when the service last started; Stalls the times it
	// didn't get to run, the last 7 days (see stalls.go).
	ServiceStarted time.Time `json:"serviceStarted,omitempty"`
	Stalls         []Stall   `json:"stalls,omitempty"`
	// LateWakes: bait guards that woke late (Windows; see package instant's
	// latewake.go), the last 7 days: a short pause of the service or the
	// computer, or no opener at all, counted apart from the stalls.
	LateWakes []Stall           `json:"lateWakes,omitempty"`
	Health    []HealthItem      `json:"health,omitempty"`
	Persona   map[string]string `json:"persona,omitempty"` // fake identity shared by all baits
	Update    *UpdateStatus     `json:"update,omitempty"`
	// RecorderDirs are the folders ABA put a flight recorder audit rule on
	// (Windows only), so that it can take them off again whatever happens to
	// the list of stores.
	RecorderDirs []string `json:"recorderDirs,omitempty"`
	// RecorderOwners binds each lower-case Windows directory to the SID
	// used to arm it, including while account removal awaits cleanup.
	RecorderOwners map[string]string `json:"recorderOwners,omitempty"`
	// ClientDirs are the Discord modules folders ABA put its audit rule on
	// (Windows; see service/clients_windows.go), with whose they are, so
	// uninstalling takes it off whatever happened to the settings.
	ClientDirs []ClientDir `json:"clientRules,omitempty"`
	// BaitOwners are the people ABA has planted baits for (by SID, see
	// BaitState.Owner), with their folders as they were then: whatever
	// happens to the settings, every bait on record can still be put right
	// or taken away through its own person's folders (see OwnerOf).
	BaitOwners map[string]UserInfo `json:"baitOwners,omitempty"`
	// FormerFileIDs are baits that were moved away (Windows file ID -> the
	// bait's path): the moved file is still the bait as far as reading it
	// goes, wherever it is now (the Recycle Bin, another folder), so reading
	// it later is caught like reading the bait. Capped (see KeepFormerID).
	FormerFileIDs map[string]string `json:"formerFileIds,omitempty"`
	// Protected is whom this install protects (a SID; a user ID on Linux and
	// macOS), set by setup: on a first install and when protection is moved
	// to someone else on purpose. Empty on installs from before it was kept
	// (see install.Person).
	Protected string `json:"protected,omitempty"`
	// AppNews is the one notification after an update brought the desktop
	// app to a PC that didn't have it: AppNewsOwed (since AppNewsSince)
	// until the service has shown it (AppNewsSent), or it's no longer worth
	// showing (AppNewsDropped: an install was run by hand, the app was left
	// out, or it couldn't run for two weeks).
	AppNews      string    `json:"appNews,omitempty"`
	AppNewsSince time.Time `json:"appNewsSince,omitempty"`
	// AppRefreshed is the version the service last refreshed ABA's entries
	// for (Installed apps, Start menu, the notifications' name): an update
	// by hand from v0.10.x ran the old version's code, which knew none of
	// the new ones.
	AppRefreshed string `json:"appRefreshed,omitempty"`
	// DecoysRefreshed is the version that last refreshed the decoys planted
	// with older fake content (install.RefreshDecoys): once per version.
	DecoysRefreshed string `json:"decoysRefreshed,omitempty"`

	HistoryBase string `json:"whatsNewBase,omitempty"`
	// Preserve these records across state writes.
	Digest        json.RawMessage `json:"weekly,omitempty"`
	DeliveryCheck json.RawMessage `json:"phoneTest,omitempty"`
	Snapshots     json.RawMessage `json:"undo,omitempty"`
	// Waiting are the baits macOS or Windows didn't let ABA plant yet, by ID
	// (macOS's privacy protection refused their folder; Windows' Controlled
	// folder access refused their file, or their Documents folder isn't
	// there: see baits.Refused). They aren't baits yet, so nothing counts
	// them as planted or watched; the service plants them by itself once it
	// may (see baits.PlantWaiting).
	Waiting map[string]*WaitingBait `json:"waiting,omitempty"`
	// Awaiting are the fake browser profiles setup would have planted but
	// for the browser not being there: planted once it is (the service's
	// health check, latebrowsers.go), by ID, since when. Off the list when
	// chosen, planted or removed.
	Awaiting map[string]time.Time `json:"awaiting,omitempty"`
	// AwaitingSet: Awaiting was made (once, at the first health check of a
	// version that keeps it): browsers that go later don't join it, so a
	// fake profile you removed never comes back through it.
	AwaitingSet bool            `json:"awaiting_set,omitempty"`
	Requests    json.RawMessage `json:"reports,omitempty"`
	// Off is when protection was off, and what ABA knows about its own
	// stops (package offwatch).
	Off             *OffWatch       `json:"off,omitempty"`
	HeartbeatRecord json.RawMessage `json:"quiet,omitempty"`
	// Known are the lasting states the person told ABA they know about
	// ("I know, it's on purpose"), by HealthItem.Key (see known.go).
	Known        map[string]KnownState `json:"known,omitempty"`
	KnownChanges []KnownChange         `json:"knownChanges,omitempty"`
	// LetRun are the runs the person answered an alert about (Let it run,
	// It's mine), by process number and start: the rest of each run is
	// part of that alert (see the engine's answered.go). Written before the
	// run is let go, so that ABA knows it before the run's next step.
	LetRun []LetRun `json:"letRun,omitempty"`
	// BudgetAlways are the programs the person always allowed to read the
	// stores a held card named ("Always allow this program for these
	// stores", the engine's budget.go): kept until taken back.
	BudgetAlways []BudgetAlways `json:"budgetAlways,omitempty"`
	// RemoteMine: "It was me" said on a remote-session catch: that remote
	// session is the person's own, and ABA stays quiet about bait opens
	// for the rest of it (see the engine's remotecut.go).
	RemoteMine []RemoteMine `json:"remoteMine,omitempty"`
}

// RemoteMine is one "It was me" on a remote-session catch: the tool (as
// the alert names it: "AnyDesk", "Remote Desktop"), when, and the alert.
type RemoteMine struct {
	Tool    string    `json:"tool"`
	At      time.Time `json:"at"`
	AlertID string    `json:"alertId,omitempty"`
}

// NoteRemoteMine records it (and forgets those a day old: a session that
// long is over by now, or said again).
func (s *State) NoteRemoteMine(tool, alertID string, now time.Time) {
	keep := s.RemoteMine[:0]
	for _, m := range s.RemoteMine {
		if now.Sub(m.At) < 24*time.Hour && !strings.EqualFold(m.Tool, tool) {
			keep = append(keep, m)
		}
	}
	s.RemoteMine = append(keep, RemoteMine{Tool: tool, At: now, AlertID: alertID})
}

// RealCoverage records the last check of real stores across protected accounts.
// A nil Apps means the check was inconclusive. An empty list means no real
// files were confirmed. Never put store IDs, names, paths or reasons here.
type RealCoverage struct {
	CheckedAt time.Time         `json:"checkedAt"`
	Apps      []RealAppCoverage `json:"apps"`
}

type RealAppCoverage struct {
	App   string `json:"app"` // canonical catalog app
	Kind  string `json:"kind"`
	State string `json:"state"` // watched | partial | unwatched
}

// BudgetAlways is one program always allowed on the stores a held card
// named (State.BudgetAlways): its lineage, its file, and the units.
type BudgetAlways struct {
	Lineage string   `json:"lineage"`
	Image   string   `json:"image"`
	Units   []string `json:"units"`
	// Prog: the program as allowed: Image, or for an interpreter Image
	// and the script it ran ("\x00" between). Empty on older records.
	Prog string `json:"prog,omitempty"`
	// Read: the stores the held card named, in words (for aba allow list).
	Read    []string  `json:"read,omitempty"`
	AlertID string    `json:"alertId,omitempty"`
	At      time.Time `json:"at"`
}

// Program is the program b allows: Prog, or Image on an older record.
func (b BudgetAlways) Program() string {
	if b.Prog != "" {
		return b.Prog
	}
	return b.Image
}

// TakeBackAlways removes the n-th (from 1) always-allowed program, as
// `aba allow list` numbers them.
func (st *State) TakeBackAlways(n int) (BudgetAlways, bool) {
	if n < 1 || n > len(st.BudgetAlways) {
		return BudgetAlways{}, false
	}
	gone := st.BudgetAlways[n-1]
	st.BudgetAlways = append(st.BudgetAlways[:n-1:n-1], st.BudgetAlways[n:]...)
	return gone, true
}

// budgetAlwaysMost bounds State.BudgetAlways (the oldest go first).
const budgetAlwaysMost = 256

// NoteBudgetAlways records b, in place of an earlier one for the same
// program of the same lineage (whose units it keeps too).
func (st *State) NoteBudgetAlways(b BudgetAlways) {
	var keep []BudgetAlways
	for _, x := range st.BudgetAlways {
		if x.Lineage == b.Lineage && strings.EqualFold(x.Program(), b.Program()) {
			for _, u := range x.Units {
				if !slices.Contains(b.Units, u) {
					b.Units = append(b.Units, u)
				}
			}
			continue
		}
		keep = append(keep, x)
	}
	keep = append(keep, b)
	if len(keep) > budgetAlwaysMost {
		keep = keep[len(keep)-budgetAlwaysMost:]
	}
	st.BudgetAlways = keep
}

// LetRun is one run the person answered an alert about (State.LetRun).
type LetRun struct {
	AccountID  string    `json:"accountId,omitempty"`
	AlertID    string    `json:"alertId"`
	PID        uint32    `json:"pid"`
	CreateTime int64     `json:"createTime"`
	At         time.Time `json:"at"`
}

// letRunKeep is how long a LetRun is kept on record, and letRunMost how
// many: a run that lasts longer than a day is answered again if asked.
const (
	letRunKeep = 24 * time.Hour
	letRunMost = 64
)

// NoteLetRun records that the person answered alertID, about the runs
// (process number and start) in runs, at now: a run's later answer takes
// the place of its earlier one. Old ones are forgotten meanwhile.
func (st *State) NoteLetRun(alertID string, runs []LetRun, now time.Time) {
	var keep []LetRun
	for _, r := range st.LetRun {
		if now.Sub(r.At) >= letRunKeep || now.Before(r.At.Add(-time.Hour)) {
			continue
		}
		dup := false
		for _, n := range runs {
			dup = dup || (n.PID == r.PID && n.CreateTime == r.CreateTime)
		}
		if !dup {
			keep = append(keep, r)
		}
	}
	for _, n := range runs {
		if n.PID == 0 || n.CreateTime == 0 {
			continue
		}
		n.AlertID, n.At = alertID, now
		keep = append(keep, n)
	}
	if len(keep) > letRunMost {
		keep = keep[len(keep)-letRunMost:]
	}
	st.LetRun = keep
}

// WaitingBait is a bait macOS or Windows refused to let ABA plant
// (State.Waiting).
type WaitingBait struct {
	Name  string    `json:"name"`
	Owner string    `json:"owner,omitempty"` // whose folders it goes in (a user ID)
	Since time.Time `json:"since"`
	Tried time.Time `json:"tried"` // the last time ABA tried
	Why   string    `json:"why,omitempty"`
}

// State.AppNews.
const (
	AppNewsOwed    = "owed"
	AppNewsSent    = "sent"
	AppNewsDropped = "dropped"
)

// UpdateStatus records what the auto-updater last did.
type UpdateStatus struct {
	Restored   bool      `json:"restored,omitempty"`
	FailedAt   time.Time `json:"failedAt,omitzero"`
	Failed     bool      `json:"failed,omitempty"` // Last install attempt failed. Only a successful install clears it.
	LastCheck  time.Time `json:"lastCheck,omitempty"`
	Latest     string    `json:"latest,omitempty"`     // newest release seen
	LastResult string    `json:"lastResult,omitempty"` // human-readable outcome of the last check/apply
	UpdatedAt  time.Time `json:"updatedAt,omitempty"`
	UpdatedTo  string    `json:"updatedTo,omitempty"`
}

type BaitState struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"` // "file" | "decoy" | "canary"
	Files       []BaitFile `json:"files"`
	CreatedDirs []string   `json:"createdDirs,omitempty"` // dirs ABA created (removed on uninstall/retire)
	// Content is the revision of the fake content it was planted with
	// (baits.ContentRev): an update refreshes a bait ABA planted with an
	// older one, if it's still exactly as ABA left it (install.RefreshDecoys).
	Content    int       `json:"content,omitempty"`
	Status     string    `json:"status"` // ok | missing | retired | error
	StatusNote string    `json:"statusNote,omitempty"`
	RetiredAt  time.Time `json:"retiredAt,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	LastCheck  time.Time `json:"lastCheck,omitempty"`
	// Owner is the person whose folders the bait is in (their SID; a user ID
	// on Linux and macOS). Empty on baits planted before it was recorded:
	// see OwnerOf.
	Owner string `json:"owner,omitempty"`
	// Hidden: ABA hid the files it made for this bait (see
	// BaitConfig.Hidden), so it shows them again when that's switched off.
	// False: ABA never hid them, and leaves the flag as it finds it.
	Hidden bool `json:"hidden,omitempty"`
	// Registry (Windows) are the registry values ABA set for the bait (see
	// baits.Spec.Registry): taken away with it, while they still say what
	// ABA wrote.
	Registry []BaitReg `json:"registry,omitempty"`
	// An inner bait's re-plants (see baits/inner.go): how many in all, how
	// many in a row (each waits longer), and when the last was.
	Replants      int       `json:"replants,omitempty"`
	ReplantStreak int       `json:"replantStreak,omitempty"`
	ReplantedAt   time.Time `json:"replantedAt,omitzero"`
}

// BaitReg is a registry value a bait set, below the owner's
// HKEY_CURRENT_USER: its key, its name and what ABA wrote in it, and the
// keys ABA had to make for it (from the highest down), removed with it once
// they're empty.
type BaitReg struct {
	Key   string   `json:"key"`
	Value string   `json:"value"`
	Data  string   `json:"data"`
	Made  []string `json:"made,omitempty"`
}

// OwnerOf is the person bait bs belongs to, to work on its files as: cur
// (the protected person) when it's theirs or isn't marked, otherwise its
// owner as recorded in BaitOwners. An owner with no record gets their ID
// and cur's bait names, and nothing else (the operating system's list of
// profiles has the rest: see baits.newFS).
func (st *State) OwnerOf(bs *BaitState, cur UserInfo) UserInfo {
	if bs == nil || bs.Owner == "" || bs.Owner == cur.SID {
		return cur
	}
	if o, ok := st.BaitOwners[bs.Owner]; ok && o.SID == bs.Owner {
		return o
	}
	return UserInfo{SID: bs.Owner, Variant: cur.Variant, Embedded: cur.Embedded, Names: cur.Names, DecoyBrowser: cur.DecoyBrowser}
}

// RecordOwner keeps u's folders on record as a bait owner, and forgets
// owners with neither an enrolled profile nor a remaining bait.
func (st *State) RecordOwner(u UserInfo) {
	if u.SID == "" {
		return
	}
	if st.BaitOwners == nil {
		st.BaitOwners = map[string]UserInfo{}
	}
	st.BaitOwners[u.SID] = u
	st.pruneOwners(u.SID)
}

func (st *State) pruneOwners(keep string) {
	used := map[string]bool{keep: true}
	for _, sid := range st.RecorderOwners {
		used[sid] = true
	}
	for _, bs := range st.Baits {
		used[bs.Owner] = true
	}
	for sid := range st.BaitOwners {
		if a, enrolled := st.Accounts[sid]; !used[sid] && (!enrolled || a.Off) {
			delete(st.BaitOwners, sid)
		}
	}
}

// maxFormerIDs is how many moved-away bait files are remembered.
const maxFormerIDs = 256

// KeepFormerID remembers a moved-away bait file (see FormerFileIDs).
func (st *State) KeepFormerID(id, baitPath string) {
	if st.FormerFileIDs == nil {
		st.FormerFileIDs = map[string]string{}
	}
	for k := range st.FormerFileIDs {
		if len(st.FormerFileIDs) < maxFormerIDs {
			break
		}
		delete(st.FormerFileIDs, k)
	}
	st.FormerFileIDs[id] = baitPath
}

type BaitFile struct {
	Path    string    `json:"path"`
	Audit   bool      `json:"audit"`          // has the read/delete audit rule
	Text    string    `json:"text,omitempty"` // content for `bait show` (text baits only), so viewing never reads the file
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
	Created bool      `json:"created"` // ABA created it (vs adopted an existing file)
}

type Isolation struct {
	Since   time.Time `json:"since"`
	AlertID string    `json:"alertId"`
	Method  string    `json:"method"` // "wfp" | "adapters"
}

type BlockedProgram struct {
	Path    string    `json:"path"`
	AlertID string    `json:"alertId"`
	Since   time.Time `json:"since"`
	// Ran: what actually ran, as the service read it while the caught
	// program still ran (final Mac run, check 3+): RanKnown, it was read;
	// RanSHA256, the fingerprint of the file that ran ("" with RanKnown:
	// the file at Path isn't what ran, a program swapped for another while
	// it ran, and nothing of what ran can be fingerprinted). Another start
	// is ended after "Kill it" by that fingerprint, never by whatever file
	// is at Path later. Not read: the file at Path (as before it was kept).
	RanKnown  bool   `json:"ranKnown,omitempty"`
	RanSHA256 string `json:"ranSha256,omitempty"`
	RanSize   int64  `json:"ranSize,omitempty"`
}

type FrozenProcess struct {
	PID        uint32    `json:"pid"`
	CreateTime int64     `json:"createTime"` // FILETIME as int64; guards against PID reuse
	Image      string    `json:"image"`
	AlertID    string    `json:"alertId"`
	Since      time.Time `json:"since"`
	// Above: frozen with the catch because it's above the caught program
	// in the chain that started it (what started the program that started
	// it…, and what that had started besides), and let go, never ended, by
	// "Not mine" and "End it": a program with nothing of its own to run
	// (your shell or terminal, Explorer, an app that only opened it) or one
	// whose script a rule of yours vouches for. A host up there running
	// what nobody vouches for (a script, a DLL, a web address, a command
	// written into its start) isn't Above: it's the stealer's own loader,
	// ended with it.
	//
	// Runs is what a host up there was running (one of the Run* kinds, ""
	// for nothing), Script the file (a script, a DLL) or web address, or
	// the command, as ABA's record of process starts had it when it
	// started (never its command line as it is now: a program can rewrite
	// that). "Not mine" names it and offers a script, or a DLL from your
	// folders, for the quarantine.
	Above  bool   `json:"above,omitempty"`
	Runs   string `json:"runs,omitempty"`
	Script string `json:"script,omitempty"`
}

// What a host program above a caught one was running (FrozenProcess Runs).
const (
	RunScript  = "script"  // a script file
	RunDLL     = "dll"     // a DLL (rundll32, regsvr32)
	RunURL     = "url"     // a web address (mshta https://…)
	RunCommand = "command" // a command written into its start (-EncodedCommand, sh -c, osascript -e), or piped into it
	RunUnknown = "unknown" // something, but ABA has no record of what
)

type HealthItem struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	// Key names a lasting state the person may have chosen (Windows
	// Defender off, a port another program holds): a check that can say
	// it sets Key on its line whether it's OK or not, and State to what
	// exactly is the case now ("removed", "rtp-off"). See known.go.
	Key   string `json:"key,omitempty"`
	State string `json:"state,omitempty"`
	// Known: not OK, but the person told ABA they know about this very
	// state (State.Known): not a problem until it changes.
	Known bool `json:"known,omitempty"`
}

// Bad reports whether the line is a problem: not OK, and not a state the
// person said they know about.
func (h HealthItem) Bad() bool { return !h.OK && !h.Known }

func NewState() *State {
	return &State{Baits: map[string]*BaitState{}, DialCache: map[string][]string{}}
}

// LoadState reads state without locking (safe: writes are atomic renames).
// A state file that isn't JSON at all (before v0.12.0 a power cut could
// leave it full of zeros: issue #139) is read from the backup copy
// UpdateState keeps, or as a fresh state when there's none: the service
// starts and Setup repairs, instead of both stopping at "parse state" for
// good. (UpdateState then moves the damaged file aside: see recoverState.)
func LoadState() (*State, error) {
	s, _, err := loadState()
	return s, err
}

// loadState is LoadState, plus what was wrong with the state file if it
// had to be recovered ("" when it was fine).
func loadState() (*State, string, error) {
	return loadStateAt(paths.StateFile(), stateBackup())
}

func loadStateAt(main, backup string) (*State, string, error) {
	s, err := readState(main, true)
	if err == nil || !damaged(err) {
		return s, "", err
	}
	why := err.Error()
	if b, berr := readState(backup, false); berr == nil {
		return b, why + "; read the backup copy instead", nil
	}
	return NewState(), why + "; no usable backup copy, started fresh", nil
}

// readState reads one state file; missingOK: a file that isn't there is a
// fresh state (the main file before the first save).
func readState(path string, missingOK bool) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && missingOK {
		return NewState(), nil
	}
	if err != nil {
		return nil, err
	}
	s := NewState()
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	if s.Baits == nil {
		s.Baits = map[string]*BaitState{}
	}
	if s.DialCache == nil {
		s.DialCache = map[string][]string{}
	}
	return s, nil
}

// damaged: the state file isn't JSON at all (zeros, cut short, empty). A
// file that is JSON but doesn't fit (written by a newer ABA) isn't damaged
// and is never replaced.
func damaged(err error) bool {
	var syn *json.SyntaxError
	return errors.As(err, &syn) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "unexpected end of JSON input")
}

func stateBackup() string { return paths.StateFile() + ".bak" }

// StateRecovered, if set, is told when a damaged state file was recovered
// (the service logs it).
var StateRecovered func(why string)

// recoverState moves a damaged state file aside (kept, next to it, for a
// bug report) so the fresh or backed-up state can be saved in its place.
func recoverState(why string) {
	p := paths.StateFile()
	os.Rename(p, p+".damaged-"+time.Now().UTC().Format("20060102-150405"))
	if StateRecovered != nil {
		StateRecovered(why)
	}
}

// backupEvery: how often UpdateState refreshes the backup copy of the state
// (and at once whenever what ABA would have to undo changes: restoreKey), so a
// damaged file costs little.
const backupEvery = 10 * time.Minute

var lastBackup struct {
	sync.Mutex
	at  time.Time
	key string
}

func backupState(s *State) { backupStateAt(stateBackup(), s) }

func backupStateAt(path string, s *State) {
	key := restoreKey(s)
	lastBackup.Lock()
	defer lastBackup.Unlock()
	if time.Since(lastBackup.at) < backupEvery && key == lastBackup.key {
		return
	}
	if writeJSONAtomic(path, s) == nil {
		lastBackup.at, lastBackup.key = time.Now(), key
	}
}

// restoreKey sums up what the backup copy must never lag behind: everything ABA
// needs to take back what it did. The baits and whose they are; an
// isolation and the network adapters it turned off (only the state knows
// which, so only it can turn them back on); the programs it froze, is still
// deciding about, or blocked; the audit rules it added and the audit
// settings from before. A state file damaged right after an incident then
// never leaves a PC offline, or a program blocked, with nothing on record to
// undo it. None of it changes on its own, so this costs no extra writes in
// between.
func restoreKey(s *State) string {
	ids := make([]string, 0, len(s.Baits))
	for id := range s.Baits {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	b, _ := json.Marshal(struct {
		Baits                 []string
		BaitOwners            map[string]UserInfo
		Isolation             *Isolation
		DisabledAdapters      []string
		Frozen, Pending       []FrozenProcess
		Blocked               []BlockedProgram
		RecorderDirs          []string
		RecorderOwners        map[string]string
		ClientDirs            []ClientDir
		AuditOriginal         *uint32
		RegistryAuditOriginal *uint32
	}{ids, s.BaitOwners, s.Isolation, s.DisabledAdapters, s.Frozen, s.Pending, s.Blocked,
		s.RecorderDirs, s.RecorderOwners, s.ClientDirs, s.AuditOriginal, s.RegistryAuditOriginal})
	return string(b)
}

// UpdateState runs fn on the current state under a machine-wide lock (shared
// by the service and the CLI: lockState, in protect_<os>.go) and saves the
// result. Requires admin (the data dir is admin-write-only).
// SlowLock, if set, is told whenever the state lock is held for more than 2 s
// (the service logs it). Long holds block `aba release` and friends.
var SlowLock func(held time.Duration, caller string)

func LockAlerts() (func(), error) { return lockAlerts() }

func UpdateState(fn func(*State) error) error {
	unlock, err := lockState()
	if err != nil {
		return err
	}
	start := time.Now()
	defer func() {
		unlock()
		if d := time.Since(start); d > 2*time.Second && SlowLock != nil {
			_, file, line, _ := runtime.Caller(2)
			SlowLock(d, fmt.Sprintf("%s:%d", filepath.Base(file), line))
		}
	}()
	s, why, err := loadState()
	if err != nil {
		return err
	}
	if why != "" {
		recoverState(why)
	}
	if err := fn(s); err != nil {
		return err
	}
	if err := writeJSONAtomic(paths.StateFile(), s); err != nil {
		return err
	}
	backupState(s)
	return nil
}

func (s *State) IsFrozen(alertID string) bool {
	for _, f := range s.Frozen {
		if f.AlertID == alertID {
			return true
		}
	}
	return false
}

func (s *State) IsBlocked(path string) bool {
	for _, b := range s.Blocked {
		if paths.Same(b.Path, path) {
			return true
		}
	}
	return false
}

// ClientDir is a Discord modules folder with ABA's audit rule on it, and the
// SID of the person whose folder it is.
type ClientDir struct {
	Path string `json:"path"`
	SID  string `json:"sid,omitempty"`
}

// UpkeepAsk is one bait upkeep the command line asked the service for
// (State.Upkeep), and, once done, what came of it.
type UpkeepAsk struct {
	ID    string    `json:"id"`
	Op    string    `json:"op"` // "sync", "catalog", "rename" or "replant"
	Arg   string    `json:"arg,omitempty"`
	Asked time.Time `json:"asked"`
	Done  time.Time `json:"done,omitzero"`
	Said  string    `json:"said,omitempty"` // what the upkeep said it did
	Err   string    `json:"err,omitempty"`
}
