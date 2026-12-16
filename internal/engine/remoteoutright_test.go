package engine

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Security review 2026-12-14, U04 round 3 (a): a program caught outright
// (critical and frozen on its own) that was started during a live incoming
// session with the keyboard at the remote end gets the session cut too,
// unless the switch says alert only. Its verdict and alert stay its own.
func TestOutrightCatchCutsTheSession(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	var born time.Time
	remoteBorn = func(int64) time.Time { return born }
	stealer := `C:\Users\bob\Downloads\invoice.exe`
	crit := classify.Verdict{Tier: config.TierCritical, Reasons: []string{"nothing vouches for invoice.exe"}}
	for _, c := range []struct {
		name string
		live RemoteSession
		v    classify.Verdict
		born time.Duration
		off  bool
		mine bool
		cut  bool // the session is cut
		plan bool // the rule applies at all
	}{
		{name: "started during an AnyDesk session: cut", live: anyDeskIn, v: crit, born: time.Minute, plan: true, cut: true},
		{name: "started during Remote Desktop: disconnected", live: rdpIn, v: crit, born: time.Minute, plan: true, cut: true},
		{name: "running since before the session: not", live: anyDeskIn, v: crit, born: -time.Hour},
		{name: "an SSH session: never cut, said (final Windows run, line 14)", live: sshIn, v: crit, born: time.Minute, plan: true},
		{name: "an SSH session, running since before it: not", live: sshIn, v: crit, born: -time.Hour},
		{name: "It was me for this session: not", live: anyDeskIn, v: crit, born: time.Minute, mine: true},
		{name: "alert only: frozen as ever, the session left", live: anyDeskIn, v: crit, born: time.Minute, off: true, plan: true},
		{name: "critical but left running (NoStop): not", live: anyDeskIn, v: classify.Verdict{Tier: config.TierCritical, NoStop: true}, born: time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, o, log := remoteEngine(t, c.off, c.live)
			born = e.remote.since[strings.ToLower(c.live.Tool)].Add(c.born)
			if c.mine {
				log.mine = []config.RemoteMine{{Tool: c.live.Tool, At: time.Now().Add(time.Second)}}
			}
			v, plan := e.remoteVerdict(e.classifier, c.v, stealer, 4321, provenance.Result{}, "read", false)
			if v.Tier != c.v.Tier || v.Remote != nil || v.NoStop != c.v.NoStop {
				t.Fatalf("the verdict changed: %+v", v)
			}
			if (plan != nil) != c.plan {
				t.Fatalf("plan %+v, want %v", plan, c.plan)
			}
			if plan == nil {
				return
			}
			a := &alerts.Alert{ID: "o1", Title: "invoice.exe read Passwords", Summary: "ABA froze invoice.exe.", Verdict: v}
			e.cutRemote(a, plan)
			cut := len(o.cut) > 0 || len(log.disconnected) > 0
			if cut != c.cut {
				t.Fatalf("cut %v (froze %v, disconnected %v), want %v", cut, o.suspended, log.disconnected, c.cut)
			}
			if c.live.Kind == "ssh" {
				if cut || a.Verdict.SessionCut != nil || len(o.suspended) > 0 || a.Summary != "ABA froze invoice.exe. It was started while someone connected through sshd from 198.51.100.7. The SSH session was left as it is (it's a command line of its own, not your screen: ABA stops what was started in it, not the session). If it wasn't you, end it yourself." {
					t.Fatalf("ssh: cut %v, mark %+v, froze %v, %q", cut, a.Verdict.SessionCut, o.suspended, a.Summary)
				}
				return
			}
			if a.Verdict.SessionCut == nil || a.Verdict.SessionCut.Tool != c.live.Tool {
				t.Fatalf("no session on the alert for its It was me: %+v", a.Verdict.SessionCut)
			}
			if a.Title != "invoice.exe read Passwords" || a.Verdict.Remote != nil || !strings.HasPrefix(a.Summary, "ABA froze invoice.exe. It was started while someone connected through "+c.live.Tool) {
				t.Fatalf("alert: %q %q %+v", a.Title, a.Summary, a.Verdict.Remote)
			}
			if c.off && !strings.Contains(a.Summary, "left as it is") || c.cut && !strings.Contains(a.Summary, "cut the remote session too") {
				t.Fatalf("summary %q", a.Summary)
			}
		})
	}
}

// U04 round 3 (b): a session ABA can't be sure of (an always-on management
// agent seen only by what it sends) is told about, never cut, whatever the
// switch says; the alert says why.
func TestUnsureSessionOnlyAlerts(t *testing.T) {
	pulse := RemoteSession{Tool: "Pulseway", Kind: "remote", PID: rcTool, Image: anyDesk, Unsure: true}
	e, o, log := remoteEngine(t, false, pulse)
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if plan == nil || v.Tier != config.TierCritical || !v.NoStop || v.Remote == nil || v.Remote.Off {
		t.Fatalf("verdict %+v plan %+v", v, plan)
	}
	a := &alerts.Alert{ID: "u1", Verdict: v, Baits: []alerts.BaitHit{{Name: "Passwords"}}}
	frozen, blocked := e.cutRemote(a, plan)
	if len(frozen)+len(blocked)+len(o.suspended)+len(log.disconnected)+len(log.procsAsked) != 0 || a.Verdict.Remote.Cut {
		t.Fatalf("cut a session ABA can't be sure of: %v %v %v", frozen, blocked, log.disconnected)
	}
	if !strings.Contains(a.Verdict.Remote.Why, "runs all day") || !strings.Contains(a.Summary, "couldn't cut the remote session") {
		t.Fatalf("why %q summary %q", a.Verdict.Remote.Why, a.Summary)
	}
}

// U04 round 4 (7): a reader that has exited by the time it's judged,
// critical from its file alone and started during the session: the
// session is cut all the same (nothing of the reader frozen); one started
// before the session isn't.
func TestOutrightGoneReaderCutsTheSession(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	remoteBorn = func(c int64) time.Time { return time.Unix(c, 0) }
	crit := classify.Verdict{Tier: config.TierCritical}
	e, o, _ := remoteEngine(t, false, anyDeskIn)
	since := e.remote.since["anydesk"]
	if p := e.outrightInSession(crit, 4321, since.Add(-time.Hour).Unix(), "read", false); p != nil {
		t.Fatalf("started before the session: %+v", p)
	}
	p := e.outrightInSession(crit, 4321, since.Add(time.Minute).Unix(), "read", false)
	if p == nil {
		t.Fatal("a gone reader started during the session: no cut")
	}
	a := &alerts.Alert{ID: "g1", Summary: "ABA blocked invoice.exe's file.", Verdict: crit}
	e.cutRemote(a, p)
	if len(o.cut) == 0 || !strings.Contains(a.Summary, "cut the remote session too") || slices.Contains(o.suspended, uint32(4321)) {
		t.Fatalf("cut %v frozen %v summary %q", o.cut, o.suspended, a.Summary)
	}
}

// U04 round 4 (8): a session that stops showing (a still screen sends
// little) is still live for remoteHold after its last look, for every
// rule (the outright one too); after that it's over.
func TestRemoteSessionHeldAfterItsLastLook(t *testing.T) {
	e, _, _ := remoteEngine(t, false, anyDeskIn)
	e.NoteRemote(nil, time.Now()) // the screen goes still
	if _, _, _, ok := e.remoteSession(""); !ok || !e.RemoteKeysLive() {
		t.Fatal("a still screen ended the session at once")
	}
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if plan == nil || v.Remote == nil || v.Remote.Tool != "AnyDesk" {
		t.Fatalf("held session: %+v", v)
	}
	e.mu.Lock()
	h := e.remote.held["anydesk"]
	h.until = time.Now().Add(-time.Second)
	e.remote.held["anydesk"] = h
	e.mu.Unlock()
	if _, _, _, ok := e.remoteSession(""); ok || e.RemoteKeysLive() {
		t.Fatal("still live after the hold")
	}
}

// Mac re-check 2026-12-15 (notes item 19): a program started after the
// session had ended (in the hold that follows it) is told as started
// "shortly after someone was connected", not "while"; one started during
// it is still "while", the session ended or not.
func TestOutrightCatchAfterTheSessionEndedSaysShortlyAfter(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	var born time.Time
	remoteBorn = func(int64) time.Time { return born }
	stealer := `C:\Users\bob\Downloads\invoice.exe`
	crit := classify.Verdict{Tier: config.TierCritical, Reasons: []string{"nothing vouches for invoice.exe"}}
	for _, c := range []struct {
		name  string
		after bool // started after the session ended
		ended bool
		want  string
	}{
		{"live, started during it", false, false, "It was started while someone connected through AnyDesk from 203.0.113.5."},
		{"ended, started during it", false, true, "It was started while someone connected through AnyDesk from 203.0.113.5."},
		{"ended, started after it", true, true, "It was started shortly after someone was connected through AnyDesk from 203.0.113.5."},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _, _ := remoteEngine(t, true, anyDeskIn)
			since := e.remote.since["anydesk"]
			born = since.Add(time.Second)
			if c.ended {
				end := since.Add(time.Minute)
				e.NoteRemote(nil, end) // (it stops showing a minute in: held for remoteHold)
				if c.after {
					born = end.Add(2 * time.Second)
				}
			}
			_, plan := e.remoteVerdict(e.classifier, crit, stealer, 4321, provenance.Result{}, "read", false)
			if plan == nil {
				t.Fatal("no plan")
			}
			a := &alerts.Alert{ID: "o2", Title: "invoice.exe read Passwords", Summary: "ABA froze invoice.exe.", Verdict: crit}
			e.cutRemote(a, plan)
			if !strings.Contains(a.Summary, c.want) {
				t.Fatalf("summary %q, want %q", a.Summary, c.want)
			}
		})
	}
}
