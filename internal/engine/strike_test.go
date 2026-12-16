package engine

import (
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// strikeOps is a whole Ops for the second strike's tests, on every
// system: processes by PID (alive while they have an image), what started
// each, signatures, and what was done.
type strikeOps struct {
	mu        sync.Mutex
	images    map[uint32]string
	parents   map[uint32][]procinfo.Ancestor
	lineage   map[uint32][]procinfo.Ancestor
	sigs      map[string]provenance.Result
	suspended []uint32
	resumed   []uint32
	blocked   []string
	saved     map[string]*alerts.Alert
	desktop   []string
	state     *config.State
	self      string
	logs      []string
	hashes    map[string]string // file -> SHA-256 (see installed_test.go)
}

func newStrikeOps() *strikeOps {
	return &strikeOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}, lineage: map[uint32][]procinfo.Ancestor{}, sigs: map[string]provenance.Result{},
		saved: map[string]*alerts.Alert{}, state: config.NewState()}
}

func (o *strikeOps) ImagePath(pid uint32) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if img, ok := o.images[pid]; ok {
		return img, nil
	}
	return "", procinfo.ErrGone
}
func (o *strikeOps) CreateTime(pid uint32) int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.images[pid]; ok {
		return int64(pid) * 10
	}
	return 0
}
func (o *strikeOps) Verify(p string) provenance.Result {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sigs[p]
}
func (o *strikeOps) VerifyWithin(p string, _ time.Duration) provenance.Result { return o.Verify(p) }
func (o *strikeOps) SuspendTree(pid uint32) ([]uint32, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.suspended = append(o.suspended, pid)
	return []uint32{pid}, nil
}
func (o *strikeOps) Resume(p []uint32) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.resumed = append(o.resumed, p...)
}
func (o *strikeOps) KillTree(uint32) error                          { return nil }
func (o *strikeOps) Forensics(uint32, *alerts.Process)              {}
func (o *strikeOps) BlockProgram(p string) error                    { o.blocked = append(o.blocked, p); return nil }
func (o *strikeOps) CutProcesses([]uint32) (bool, error)            { return false, nil }
func (o *strikeOps) Isolate() error                                 { return nil }
func (o *strikeOps) DisableAdapters() ([]string, error)             { return nil, nil }
func (o *strikeOps) UpdateState(fn func(*config.State) error) error { return fn(o.state) }
func (o *strikeOps) SaveAlert(a *alerts.Alert) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	cp := *a
	o.saved[a.ID] = &cp
	return nil
}
func (o *strikeOps) NotifyDesktop(a *alerts.Alert) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.desktop = append(o.desktop, a.ID)
}
func (o *strikeOps) RetireDecoy(string, string) {}
func (o *strikeOps) PendingTest() *TestRequest  { return nil }
func (o *strikeOps) UserSession(uint32) bool    { return true }
func (o *strikeOps) IsSelf(image string) bool   { return o.self != "" && image == o.self }
func (o *strikeOps) Elevated(uint32) bool       { return false }
func (o *strikeOps) Hash(p string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hashes[p]
}
func (o *strikeOps) CommandLine(uint32) string          { return "" }
func (o *strikeOps) InjectedCode(uint32) (string, bool) { return "", false }
func (o *strikeOps) SideLoaded(uint32, string, time.Duration) (string, string, string) {
	return "", "", ""
}
func (o *strikeOps) Modules(uint32) ([]string, bool)                       { return nil, true }
func (o *strikeOps) FileID(string) (string, bool)                          { return "", false }
func (o *strikeOps) Resolve(string, string, string, string) *hosted.Target { return nil }
func (o *strikeOps) Examine(string, safefile.Options) safefile.Facts       { return safefile.Facts{} }
func (o *strikeOps) Hold([]uint32)                                         {}
func (o *strikeOps) Offspring(uint32, int64) []Offspring                   { return nil }
func (o *strikeOps) Lineage(pid uint32, _ int64) []procinfo.Ancestor {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.lineage[pid]
}
func (o *strikeOps) StartOf(uint32, time.Time) (int64, string) { return 0, "" }
func (o *strikeOps) RecordedCommandLine(uint32, int64) string  { return "" }
func (o *strikeOps) Siblings(uint32) []procinfo.Ancestor       { return nil }
func (o *strikeOps) SuspendMore(uint32, []uint32) []uint32     { return nil }
func (o *strikeOps) RunningImage(string) []uint32              { return nil }
func (o *strikeOps) ClearTest()                                {}
func (o *strikeOps) VisibleWindow([]uint32) (bool, bool)       { return false, false }
func (o *strikeOps) HandleHolders([]uint32) []procinfo.Holder  { return nil }
func (o *strikeOps) Browser(uint32, string) (*procinfo.BrowserInstance, error) {
	return nil, procinfo.ErrUnsupported
}
func (o *strikeOps) SuspendTreeSparing(uint32, func(uint32, string) bool) []uint32 { return nil }
func (o *strikeOps) Ancestors(pid uint32) []procinfo.Ancestor {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.parents[pid]
}
func (o *strikeOps) Logf(f string, a ...any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.logs = append(o.logs, f)
}

// This system's programs for the tests: a script's runtime, a program it
// started, a browser and the genuine Discord app, by their paths here.
type strikePaths struct {
	bait, python, curl, browser, discord, discordSigner, browserSigner string
}

func strikePlaces() strikePaths {
	switch runtime.GOOS {
	case "windows":
		return strikePaths{bait: `C:\Users\bob\Documents\Recovery phrase.txt`,
			python:  `C:\Users\bob\AppData\Local\Programs\Python\Python313\python.exe`,
			curl:    `C:\Users\bob\AppData\Local\Temp\x\up.exe`,
			browser: `C:\Program Files\Google\Chrome\Application\chrome.exe`, browserSigner: "Google LLC",
			discord: `C:\Users\bob\AppData\Local\Discord\app-1.0.9200\Discord.exe`, discordSigner: "Discord Inc."}
	case "darwin":
		return strikePaths{bait: "/Users/a/Documents/Recovery phrase.txt",
			python:  "/Users/a/venv/bin/python3",
			curl:    "/Users/a/tmp/up",
			browser: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", browserSigner: "Developer ID Application: Google LLC (EQHXZ8M8AV)",
			discord: "/Applications/Discord.app/Contents/MacOS/Discord", discordSigner: "Developer ID Application: Discord, Inc. (53Q6R32WPB)"}
	}
	return strikePaths{bait: "/home/a/Documents/Recovery phrase.txt",
		python:  "/home/a/venv/bin/python3",
		curl:    "/home/a/tmp/up",
		browser: "/usr/bin/firefox", browserSigner: "package firefox",
		discord: "/usr/share/discord/Discord", discordSigner: "package discord"}
}

const (
	stShell  = 20 // the terminal's shell
	stReader = 30 // the command typed there that read the bait
	stChild  = 31 // what that command started
	stOther  = 40 // another program, that read nothing
	stApp    = 50 // the genuine Discord app, or a browser
	stBot    = 60 // a bot of the person's, trusted by a rule
)

// strikeEngine is an engine with the bait read by stReader already told
// about mildly (typed at a terminal): the first strike.
func strikeEngine(t *testing.T, preset string) (*Engine, *strikeOps, strikePaths) {
	t.Helper()
	p := strikePlaces()
	o := newStrikeOps()
	e := New(o, 1)
	cfg := config.Default()
	cfg.ApplyPreset(preset)
	// (The person's folders, as an install has them: on Windows, where the
	// genuine Discord app lives is under them, {local}\Discord.)
	cfg.User = realUser()
	cfg.Ignore = append(cfg.Ignore, config.IgnoreRule{Path: p.curl + "-bot"})
	st := config.NewState()
	st.Baits["seed-phrase"] = &config.BaitState{ID: "seed-phrase", Name: "Recovery phrase", Files: []config.BaitFile{{Path: p.bait, Audit: true}}}
	e.Configure(cfg, st)
	shell := procinfo.Ancestor{PID: stShell, CreateTime: stShell * 10, Image: "/bin/zsh"}
	o.images[stShell] = shell.Image
	o.images[stReader] = p.python
	o.images[stChild] = p.curl
	o.images[stOther] = p.curl
	o.images[stBot] = p.curl + "-bot"
	o.parents[stReader] = []procinfo.Ancestor{shell}
	o.parents[stChild] = []procinfo.Ancestor{{PID: stReader, CreateTime: stReader * 10, Image: p.python}, shell}
	o.parents[stOther] = []procinfo.Ancestor{shell}
	o.parents[stApp] = []procinfo.Ancestor{{PID: stReader, CreateTime: stReader * 10, Image: p.python}, shell}
	o.parents[stBot] = []procinfo.Ancestor{{PID: stReader, CreateTime: stReader * 10, Image: p.python}, shell}
	v := classify.Verdict{Tier: config.TierWarn, Typed: true, Session: shell, Reasons: []string{"python3 was run from a terminal: fine if you typed that yourself"}}
	a := &alerts.Alert{ID: "first", Tier: config.TierWarn, Verdict: v, Kind: alerts.KindRead, Status: "open",
		Baits: []alerts.BaitHit{{ID: "seed-phrase", Name: "Recovery phrase", Path: p.bait, Access: "read"}}}
	e.noteFirstStrike(v, stReader, stReader*10, p.python, "seed-phrase", p.bait, a)
	return e, o, p
}

// contact tells e what pid did and waits for its judgement.
func contact(e *Engine, c Contact) {
	place, ok := baits.UploadPlaceFor(c.Name)
	if !ok && !(c.Bare && oddPort(c.Addr.Port()) && publicAddr(c.Addr.Addr())) {
		e.Contacted(c) // (the quick filter drops it: nothing to wait for)
		return
	}
	if !e.Striking() || c.PID == e.SelfPID {
		return
	}
	if c.At.IsZero() {
		c.At = time.Now()
	}
	e.contacted(c, place, ok)
}

func caughtBy(o *strikeOps) *alerts.Alert {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, a := range o.saved {
		if a.Tier == config.TierCritical {
			return a
		}
	}
	return nil
}

func TestSecondStrike(t *testing.T) {
	tgBot := netip.MustParseAddrPort("149.154.167.220:443")
	for _, c := range []struct {
		name   string
		setup  func(e *Engine, o *strikeOps, p strikePaths)
		c      Contact
		frozen uint32 // the process the catch is about (0: no catch)
		by     string // the program named as the one that contacted it
	}{
		{name: "warned reader looks up Telegram's bot interface: frozen",
			c: Contact{PID: stReader, Name: "api.telegram.org", Lookup: true}, frozen: stReader},
		{name: "warned reader connects to Discord: frozen",
			c: Contact{PID: stReader, Name: "discord.com", Addr: netip.MustParseAddrPort("162.159.128.233:443")}, frozen: stReader},
		{name: "a program the warned reader started uploads to a file-drop site: the reader's tree is frozen",
			c: Contact{PID: stChild, Name: "upload.gofile.io", Lookup: true}, frozen: stReader, by: "up"},
		{name: "the reader exited: what it started is caught",
			setup: func(e *Engine, o *strikeOps, p strikePaths) {
				// (Windows' record of process starts still knows it.)
				delete(o.images, stReader)
				o.lineage[stChild] = []procinfo.Ancestor{{PID: stReader, CreateTime: stReader * 10, Image: p.python, Exited: true}, {PID: stShell, CreateTime: stShell * 10}}
			},
			c: Contact{PID: stChild, Name: "api.telegram.org", Lookup: true}, frozen: stChild},
		{name: "the same lookup by a program that read no bait: nothing",
			c: Contact{PID: stOther, Name: "api.telegram.org", Lookup: true}},
		{name: "a name that's no upload place: nothing",
			c: Contact{PID: stReader, Name: "pypi.org", Lookup: true}},
		{name: "after the window: nothing",
			setup: func(e *Engine, o *strikeOps, p strikePaths) {
				e.mu.Lock()
				for _, s := range e.strikes {
					s.at = s.at.Add(-strikeKeep - time.Second)
				}
				e.mu.Unlock()
			},
			c: Contact{PID: stReader, Name: "api.telegram.org", Lookup: true}},
		{name: "the genuine Discord app, started by it: nothing",
			setup: func(e *Engine, o *strikeOps, p strikePaths) {
				o.images[stApp] = p.discord
				o.sigs[p.discord] = provenance.Result{Signed: true, Valid: true, Signer: p.discordSigner}
			},
			c: Contact{PID: stApp, Name: "discord.com", Lookup: true}},
		{name: "a browser, started by it: nothing",
			setup: func(e *Engine, o *strikeOps, p strikePaths) {
				o.images[stApp] = p.browser
				o.sigs[p.browser] = provenance.Result{Signed: true, Valid: true, Signer: p.browserSigner}
			},
			c: Contact{PID: stApp, Name: "api.telegram.org", Lookup: true}},
		{name: "a program you trusted, started by it: nothing",
			c: Contact{PID: stBot, Name: "api.telegram.org", Lookup: true}},
		{name: "a program ABA's service started (registered, own.go): nothing",
			setup: func(e *Engine, o *strikeOps, p strikePaths) { e.RegisterOwn(stChild, o.CreateTime(stChild)) },
			c:     Contact{PID: stChild, Name: "api.telegram.org", Lookup: true}},
		{name: "ABA's own process: nothing",
			c: Contact{PID: 1, Name: "api.telegram.org", Lookup: true}},
		{name: "the terminal's shell itself: nothing",
			c: Contact{PID: stShell, Name: "api.telegram.org", Lookup: true}},
		{name: "a bare address on an unusual port: told about again, not frozen",
			c: Contact{PID: stReader, Addr: netip.MustParseAddrPort("203.0.113.9:4444"), Bare: true}},
		{name: "Telegram's address, connected to by its name: frozen",
			c: Contact{PID: stReader, Name: "api.telegram.org", Addr: tgBot}, frozen: stReader},
	} {
		t.Run(c.name, func(t *testing.T) {
			if runtime.GOOS == "linux" && strings.HasPrefix(c.name, "a browser") {
				// (Linux tells a genuine browser by the package that owns its
				// file, in a folder only root can write to: a real file,
				// which a test's path isn't. classify's tests have it.)
				t.Skip("a browser is told by its real file on Linux")
			}
			e, o, p := strikeEngine(t, "balanced")
			if c.setup != nil {
				c.setup(e, o, p)
			}
			contact(e, c.c)
			a := caughtBy(o)
			if c.frozen == 0 {
				if a != nil {
					t.Fatalf("caught: %s (%s)", a.Title, a.Summary)
				}
				if len(o.suspended) != 0 {
					t.Fatalf("frozen: %v", o.suspended)
				}
				return
			}
			if a == nil {
				t.Fatalf("not caught; log: %v", o.logs)
			}
			if a.Process == nil || a.Process.PID != c.frozen || len(o.suspended) == 0 || o.suspended[0] != c.frozen {
				t.Fatalf("caught %+v, frozen %v; want %d", a.Process, o.suspended, c.frozen)
			}
			s := a.Verdict.Strike
			by := c.by
			if by != "" && runtime.GOOS == "windows" {
				by += ".exe" // (Windows names a program by its file: up.exe)
			}
			if s == nil || s.Bait != "seed-phrase" || s.By != by {
				t.Fatalf("strike mark %+v", s)
			}
			if !strings.Contains(a.Summary, "Recovery phrase") || !strings.Contains(a.Summary, "That is how stealers send out what they take") {
				t.Errorf("summary: %s", a.Summary)
			}
			if !a.Did(config.ActionFreeze) || !a.Did(config.ActionBlockProgram) {
				t.Errorf("actions: %+v", a.Actions)
			}
			if len(a.Baits) != 1 || a.Baits[0].ID != "seed-phrase" || a.Baits[0].Access != "read" {
				t.Errorf("baits: %+v", a.Baits)
			}
			// Once is enough: the same place again does nothing more.
			n := len(o.suspended)
			contact(e, c.c)
			if len(o.suspended) != n {
				t.Errorf("frozen again: %v", o.suspended)
			}
		})
	}
}

// A connection straight to an address on an unusual port is told about
// again, louder (the warning says so), never frozen; on a usual port, to a
// local address or a looked-up name, it's nothing.
func TestSecondStrikeBareAddress(t *testing.T) {
	e, o, _ := strikeEngine(t, "balanced")
	contact(e, Contact{PID: stReader, Addr: netip.MustParseAddrPort("203.0.113.9:443"), Bare: true})
	contact(e, Contact{PID: stReader, Addr: netip.MustParseAddrPort("192.168.1.20:4444"), Bare: true})
	contact(e, Contact{PID: stReader, Addr: netip.MustParseAddrPort("203.0.113.9:4444"), Name: "game.example.net"})
	if len(o.saved) != 0 || len(o.desktop) != 0 {
		t.Fatalf("told about: %v", o.saved)
	}
	contact(e, Contact{PID: stReader, Addr: netip.MustParseAddrPort("203.0.113.9:4444"), Bare: true})
	if len(o.suspended) != 0 {
		t.Fatalf("frozen: %v", o.suspended)
	}
	a := o.saved["first"]
	if a == nil || a.Tier != config.TierWarn || a.Verdict.Strike == nil || a.Verdict.Strike.Kind != "direct" || len(o.desktop) != 1 {
		t.Fatalf("warning not told about again: %+v (desktop %v)", a, o.desktop)
	}
	if !strings.Contains(a.Summary, "203.0.113.9:4444") || !strings.Contains(a.Summary, "Not mine") {
		t.Errorf("summary: %s", a.Summary)
	}
	// And then Telegram: caught after all.
	contact(e, Contact{PID: stReader, Name: "api.telegram.org", Lookup: true})
	if caughtBy(o) == nil {
		t.Fatal("not caught after the bare address")
	}
}

// What's remembered: a warning or a note for a bait, not a critical
// verdict, a trusted read, the shell or coding agent itself.
func TestFirstStrikeWhatCounts(t *testing.T) {
	shell := procinfo.Ancestor{PID: stShell, CreateTime: stShell * 10}
	for _, c := range []struct {
		name string
		v    classify.Verdict
		pid  uint32
		want bool
	}{
		{"typed command", classify.Verdict{Tier: config.TierWarn, Typed: true, Session: shell}, stReader, true},
		{"signed program", classify.Verdict{Tier: config.TierWarn}, stReader, true},
		{"yours, noted", classify.Verdict{Tier: config.TierInfo, Yours: true}, stReader, true},
		{"critical", classify.Verdict{Tier: config.TierCritical}, stReader, false},
		{"trusted", classify.Verdict{Tier: config.TierInfo, Ignored: true}, stReader, false},
		{"the real app at its decoy", classify.Verdict{Tier: config.TierWarn, DecoyOwner: true}, stReader, false},
		{"the shell itself", classify.Verdict{Tier: config.TierWarn, Typed: true, Session: shell}, stShell, false},
	} {
		e := New(newStrikeOps(), 1)
		e.noteFirstStrike(c.v, c.pid, int64(c.pid)*10, "/x", "seed-phrase", "/b", &alerts.Alert{})
		if got := e.Striking(); got != c.want {
			t.Errorf("%s: watched %v, want %v", c.name, got, c.want)
		}
	}
}

func TestOddPorts(t *testing.T) {
	for p, want := range map[uint16]bool{443: false, 80: false, 22: false, 4444: true, 1912: true, 7000: true, 5900: true, 0: false} {
		if oddPort(p) != want {
			t.Errorf("oddPort(%d) = %v", p, !want)
		}
	}
	for a, want := range map[string]bool{"203.0.113.9": true, "10.0.0.1": false, "100.64.1.1": false, "127.0.0.1": false, "fe80::1": false, "2606:4700::1": true, "224.0.0.1": false} {
		if publicAddr(netip.MustParseAddr(a)) != want {
			t.Errorf("publicAddr(%s) = %v", a, !want)
		}
	}
}

var _ = detect.OpStrike
