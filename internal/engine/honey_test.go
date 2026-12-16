package engine

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// honeyOps is strikeOps with command lines.
type honeyOps struct {
	*strikeOps
	cmd      map[uint32]string
	elevated bool
}

func (o *honeyOps) Elevated(uint32) bool { return o.elevated }

func (o *honeyOps) CommandLine(pid uint32) string { return o.cmd[pid] }
func (o *honeyOps) SuspendTreeSparing(root uint32, spare func(uint32, string) bool) []uint32 {
	if spare(root, o.images[root]) {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.suspended = append(o.suspended, root)
	return []uint32{root}
}

const (
	hyThief   = 70 // a program nobody vouches for, in the person's folders
	hyBrowser = 71 // the genuine browser
	hyIndexer = 73 // the system's search
)

const hyDomain = "marsh-k7q2.internal"

func honeyEngine(t *testing.T) (*Engine, *honeyOps, strikePaths) {
	t.Helper()
	p := strikePlaces()
	o := &honeyOps{strikeOps: newStrikeOps(), cmd: map[uint32]string{}}
	e := New(o, 1)
	cfg := config.Default()
	cfg.ApplyPreset("balanced")
	cfg.User = realUser()
	st := config.NewState()
	st.Persona = map[string]string{"first": "Jordan", "last": "Marsh", "email": "jordan.marsh1991@proton.me", "user": "jmarsh91", "year": "1991", "honey": hyDomain}
	list := filepath.Join(cfg.User.Documents, "passwords.txt")
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "Password list", Files: []config.BaitFile{{Path: list, Audit: true}}}
	e.Configure(cfg, st)
	o.images[hyThief] = p.curl
	o.images[hyBrowser] = p.browser
	o.sigs[p.browser] = provenance.Result{Signed: true, Valid: true, Signer: p.browserSigner}
	indexer := "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared"
	switch runtime.GOOS {
	case "windows":
		indexer = `C:\Windows\System32\SearchProtocolHost.exe`
	case "linux":
		indexer = "/usr/libexec/localsearch-extractor-3"
	}
	o.images[hyIndexer] = indexer
	return e, o, p
}

// lookUp is HoneyLookedUp, waited for.
func lookUp(e *Engine, pid uint32, name string) {
	h := HoneyLookup{At: time.Now(), PID: pid, Name: name, How: "lookup"}
	if pid == 0 || pid == e.SelfPID || !e.HoneyName(name) {
		e.HoneyLookedUp(h) // (the quick filter drops it)
		return
	}
	bait, path, ok := e.honeyBait(strings.ToLower(name))
	if ok && e.honeyOnce(pid, strings.ToLower(name), h.At) {
		e.honeyLookup(h, bait, path)
	}
}

func savedAlerts(o *honeyOps) []*alerts.Alert {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []*alerts.Alert
	for _, a := range o.saved {
		out = append(out, a)
	}
	return out
}

func TestHoneyHostCatch(t *testing.T) {
	e, o, _ := honeyEngine(t)
	if got := e.HoneyDomains(); len(got) != 1 || got[0] != hyDomain {
		t.Fatalf("honey domains %v", got)
	}
	lookUp(e, hyThief, "NAS."+hyDomain+".")
	a := caughtBy(o.strikeOps)
	if a == nil {
		t.Fatalf("not caught: %v / %v", savedAlerts(o), o.logs)
	}
	if a.Verdict.Honey == nil || a.Verdict.Honey.Host != "nas."+hyDomain || a.Verdict.Honey.Bait != "documents-passwords" {
		t.Fatalf("mark %+v", a.Verdict.Honey)
	}
	if len(a.Baits) == 0 || a.Baits[0].Access != "honey" || a.Baits[0].Path != "nas."+hyDomain || a.Baits[0].ID != "documents-passwords" {
		t.Fatalf("line %+v", a.Baits)
	}
	if !strings.Contains(a.Title, "a server only your Password list bait names") || !strings.Contains(a.Summary, "nas."+hyDomain) {
		t.Fatalf("title %q, summary %q", a.Title, a.Summary)
	}
	if len(o.suspended) == 0 || o.suspended[0] != hyThief {
		t.Fatalf("not frozen: %v", o.suspended)
	}
	// Again within the minute: weighed once.
	n := len(savedAlerts(o))
	lookUp(e, hyThief, "nas."+hyDomain)
	if len(savedAlerts(o)) != n {
		t.Fatalf("told twice")
	}
}

// What must never be a catch.
func TestHoneyHostNoFalseAlarms(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(e *Engine, o *honeyOps, p strikePaths)
		pid   uint32
		host  string
	}{
		{name: "a name under no honey domain", pid: hyThief, host: "nas.marsh-zzzz.internal"},
		{name: "a real name that only ends the same", pid: hyThief, host: "x" + hyDomain},
		{name: "ABA's own process (its checks and writes of decoys)", pid: 1, host: "nas." + hyDomain},
		{name: "a program ABA's service started (registered, own.go)", setup: func(e *Engine, o *honeyOps, p strikePaths) { e.RegisterOwn(hyThief, o.CreateTime(hyThief)) }, pid: hyThief, host: "nas." + hyDomain},
		{name: "the system's search and indexing", pid: hyIndexer, host: "nas." + hyDomain},
		{name: "a browser's preconnect or prediction, nobody driving it", pid: hyBrowser, host: "nas." + hyDomain},
		{name: "a program that's gone", setup: func(e *Engine, o *honeyOps, p strikePaths) { delete(o.images, hyThief) }, pid: hyThief, host: "nas." + hyDomain},
		{name: "no decoy naming it planted any more", setup: func(e *Engine, o *honeyOps, p strikePaths) {
			e.Configure(e.cfg, config.NewState())
		}, pid: hyThief, host: "nas." + hyDomain},
	} {
		t.Run(c.name, func(t *testing.T) {
			if runtime.GOOS == "linux" && strings.HasPrefix(c.name, "a browser") {
				t.Skip("a browser is told by its real file on Linux (classify's tests have it)")
			}
			e, o, p := honeyEngine(t)
			if c.setup != nil {
				c.setup(e, o, p)
			}
			lookUp(e, c.pid, c.host)
			time.Sleep(20 * time.Millisecond) // (what the quick filter let through runs in the background)
			if got := savedAlerts(o); len(got) != 0 {
				t.Fatalf("told: %s (%s)", got[0].Title, got[0].Summary)
			}
			if len(o.suspended) != 0 {
				t.Fatalf("frozen: %v", o.suspended)
			}
		})
	}
}

// A browser someone is driving: told about, with who, never frozen.
func TestHoneyHostDrivenBrowser(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("a browser is told by its real file on Linux (classify's tests have it)")
	}
	for _, c := range []struct {
		name, driver, says string
		setup              func(e *Engine, o *honeyOps, p strikePaths)
	}{
		{name: "started to be driven by another program", driver: "debug", says: "driven by another program",
			setup: func(e *Engine, o *honeyOps, p strikePaths) {
				o.cmd[hyBrowser] = p.browser + " --remote-debugging-port=9222"
			}},
		{name: "on a hidden desktop", driver: "hidden-desktop", says: "a desktop you can't see",
			setup: func(e *Engine, o *honeyOps, p strikePaths) {
				e.deskCases = map[string]*deskCase{"p71:710": {alert: &alerts.Alert{ID: "d"}, last: time.Now()}}
			}},
		{name: "started by a program nobody vouches for", driver: "started:up", says: "started by up",
			setup: func(e *Engine, o *honeyOps, p strikePaths) {
				o.parents[hyBrowser] = []procinfo.Ancestor{{PID: hyThief, CreateTime: hyThief * 10, Image: p.curl}}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, o, p := honeyEngine(t)
			c.setup(e, o, p)
			lookUp(e, hyBrowser, "vpn."+hyDomain)
			got := savedAlerts(o)
			if len(got) != 1 {
				t.Fatalf("%d alerts: %v", len(got), o.logs)
			}
			a := got[0]
			if a.Tier != config.TierWarn || a.Verdict.Honey == nil || !strings.HasPrefix(a.Verdict.Honey.Driver, c.driver) || !strings.Contains(a.Summary, c.says) {
				t.Fatalf("tier %s, mark %+v, summary %q", a.Tier, a.Verdict.Honey, a.Summary)
			}
			if a.Process == nil || a.Process.PID != hyBrowser || len(a.Baits) != 1 || a.Baits[0].Access != "honey" {
				t.Fatalf("alert %+v", a)
			}
			if len(o.suspended) != 0 {
				t.Fatalf("the browser was frozen: %v", o.suspended)
			}
		})
	}
}

// A browser going for a honey host during a live incoming remote session:
// the session is cut, as for a bait opened during one (remotecut.go), the
// browser never frozen; the same switch turns the cut off for both; "It
// was me" for that session keeps it quiet.
func TestHoneyHostDuringRemoteSession(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("a browser is told by its real file on Linux (classify's tests have it)")
	}
	for _, c := range []struct {
		name          string
		off, mine     bool
		alert, frozen bool
	}{
		{name: "cut by default", alert: true, frozen: true},
		{name: "the switch off: told about only", off: true, alert: true},
		{name: "It was me for this session: quiet", mine: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, o, _ := honeyEngine(t)
			e.mu.Lock()
			e.cfg.NoRemoteCut = c.off
			e.mu.Unlock()
			o.images[rcTool] = anyDesk
			var mine []config.RemoteMine
			if c.mine {
				mine = []config.RemoteMine{{Tool: "AnyDesk", At: time.Now()}}
			}
			e.SetRemoteHooks(&RemoteHooks{
				ToolProcs: func(RemoteSession) []RemoteProc { return []RemoteProc{{PID: rcTool, Image: anyDesk}} },
				ToolOf:    func(string) string { return "" },
				Mine:      func() []config.RemoteMine { return mine },
			})
			e.NoteRemote([]RemoteSession{anyDeskIn}, time.Now().Add(-time.Minute))
			lookUp(e, hyBrowser, "nas."+hyDomain)
			got := savedAlerts(o)
			if !c.alert {
				if len(got) != 0 || len(o.suspended) != 0 {
					t.Fatalf("told %d, frozen %v", len(got), o.suspended)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("%d alerts: %v", len(got), o.logs)
			}
			a := got[0]
			if a.Tier != config.TierCritical || a.Verdict.Remote == nil || a.Verdict.Honey == nil || a.Verdict.Honey.Driver != "remote:AnyDesk" ||
				!strings.HasPrefix(a.Title, "Remote session: someone connected through AnyDesk went for a server only your Password list bait names") {
				t.Fatalf("tier %s, title %q, remote %+v", a.Tier, a.Title, a.Verdict.Remote)
			}
			if slices.Contains(o.suspended, hyBrowser) {
				t.Fatalf("the browser was frozen: %v", o.suspended)
			}
			if c.frozen != slices.Contains(o.suspended, rcTool) || a.Verdict.Remote.Cut != c.frozen {
				t.Fatalf("tool frozen %v (want %v), cut %v", o.suspended, c.frozen, a.Verdict.Remote.Cut)
			}
		})
	}
}
