package engine

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// remoteOps is strikeOps that freezes what it's asked to, sparing what
// the caller spares, and cuts processes off.
type remoteOps struct {
	*strikeOps
	trees map[uint32][]uint32 // a process and what it started
	cut   []uint32
}

func (o *remoteOps) SuspendTreeSparing(root uint32, spare func(uint32, string) bool) []uint32 {
	var out []uint32
	for _, p := range append([]uint32{root}, o.trees[root]...) {
		if !spare(p, o.images[p]) {
			out = append(out, p)
			o.suspended = append(o.suspended, p)
		}
	}
	return out
}
func (o *remoteOps) CutProcesses(p []uint32) (bool, error) {
	o.cut = append(o.cut, p...)
	return true, nil
}

const (
	rcReader = 70 // Notepad, which opened the bait
	rcTool   = 80 // AnyDesk's service
	rcToolUI = 81 // AnyDesk in the person's session, started by it
)

const anyDesk = `C:\Program Files (x86)\AnyDesk\AnyDesk.exe`

// remoteEngine is an engine told who's connected (live), with hooks that
// record what they're asked to do.
type remoteHooksLog struct {
	disconnected  []RemoteSession
	procsAsked    []RemoteSession
	mine          []config.RemoteMine
	disconnectErr error
}

func remoteEngine(t *testing.T, off bool, live ...RemoteSession) (*Engine, *remoteOps, *remoteHooksLog) {
	t.Helper()
	o := &remoteOps{strikeOps: newStrikeOps(), trees: map[uint32][]uint32{rcTool: {rcToolUI, rcReader}}}
	o.images[rcReader] = `C:\Windows\System32\notepad.exe`
	o.images[rcTool] = anyDesk
	o.images[rcToolUI] = anyDesk
	e := New(o, 1)
	cfg := config.Default()
	cfg.NoRemoteCut = off
	e.Configure(cfg, config.NewState())
	log := &remoteHooksLog{}
	e.SetRemoteHooks(&RemoteHooks{
		ToolProcs: func(s RemoteSession) []RemoteProc {
			log.procsAsked = append(log.procsAsked, s)
			return []RemoteProc{{PID: rcTool, Image: anyDesk}, {PID: rcToolUI, Image: anyDesk}}
		},
		Disconnect: func(s RemoteSession) error {
			log.disconnected = append(log.disconnected, s)
			return log.disconnectErr
		},
		ToolOf: func(img string) string {
			if strings.EqualFold(img, anyDesk) {
				return "AnyDesk"
			}
			return ""
		},
		Mine: func() []config.RemoteMine { return log.mine },
	})
	e.NoteRemote(live, time.Now())
	return e, o, log
}

var (
	anyDeskIn = RemoteSession{Tool: "AnyDesk", Kind: "remote", From: "203.0.113.5", PID: rcTool, Image: anyDesk}
	rdpIn     = RemoteSession{Tool: "Remote Desktop", Kind: "rdp", From: "203.0.113.6", Hosted: true, Session: 3}
	sshIn     = RemoteSession{Tool: "sshd", Kind: "ssh", From: "198.51.100.7", Hosted: true, PID: 90}
)

// yoursNote is the verdict for the person opening their bait in Notepad
// from File Explorer: a quiet note.
func yoursNote() classify.Verdict {
	return classify.Verdict{Tier: config.TierInfo, Yours: true, Reader: "Notepad", Reasons: []string{"You opened Passwords.txt in Notepad yourself"}}
}

func judgeRemote(e *Engine, v classify.Verdict, image string) (classify.Verdict, *remotePlan) {
	return e.remoteVerdict(e.classifier, v, image, rcReader, provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}, "read", false)
}

func TestRemoteSessionRule(t *testing.T) {
	notepad := `C:\Windows\System32\notepad.exe`
	for _, c := range []struct {
		name  string
		live  []RemoteSession
		v     classify.Verdict
		image string
		mine  []config.RemoteMine
		catch bool
		tool  string
	}{
		{name: "nobody connected: a quiet note, as before", v: yoursNote(), image: notepad},
		{name: "AnyDesk connected: the same open is a catch", live: []RemoteSession{anyDeskIn}, v: yoursNote(), image: notepad, catch: true, tool: "AnyDesk"},
		{name: "Remote Desktop connected: a catch", live: []RemoteSession{rdpIn}, v: yoursNote(), image: notepad, catch: true, tool: "Remote Desktop"},
		{name: "SSH and AnyDesk: AnyDesk's, the one that can be cut", live: []RemoteSession{sshIn, anyDeskIn}, v: yoursNote(), image: notepad, catch: true, tool: "AnyDesk"},
		{name: "an everyday program's warning (Notepad opening a wallet) too", live: []RemoteSession{anyDeskIn},
			v: classify.Verdict{Tier: config.TierWarn, Reader: "Notepad", Unusual: true, Yours: true}, image: notepad, catch: true, tool: "AnyDesk"},
		{name: "the remote tool's own file transfer opening it", live: []RemoteSession{anyDeskIn},
			v: classify.Verdict{Tier: config.TierWarn}, image: anyDesk, catch: true, tool: "AnyDesk"},
		{name: "a remote tool nobody's connected through: its own business", live: []RemoteSession{rdpIn},
			v: classify.Verdict{Tier: config.TierWarn}, image: anyDesk},
		{name: "It was me, during this session: quiet", live: []RemoteSession{anyDeskIn}, v: yoursNote(), image: notepad,
			mine: []config.RemoteMine{{Tool: "AnyDesk", At: time.Now().Add(time.Second)}}},
		{name: "It was me, for another tool: still a catch", live: []RemoteSession{anyDeskIn}, v: yoursNote(), image: notepad,
			mine: []config.RemoteMine{{Tool: "TeamViewer", At: time.Now().Add(time.Second)}}, catch: true, tool: "AnyDesk"},
		{name: "It was me, in an earlier session: still a catch", live: []RemoteSession{anyDeskIn}, v: yoursNote(), image: notepad,
			mine: []config.RemoteMine{{Tool: "AnyDesk", At: time.Now().Add(-time.Hour)}}, catch: true, tool: "AnyDesk"},
		{name: "already critical: as it was", live: []RemoteSession{anyDeskIn}, v: classify.Verdict{Tier: config.TierCritical}, image: notepad},
		{name: "trusted by a rule: as it was", live: []RemoteSession{anyDeskIn}, v: classify.Verdict{Tier: config.TierInfo, Ignored: true, ByRule: true}, image: notepad},
		{name: "a typed command in an SSH session: its own rules", live: []RemoteSession{sshIn}, v: classify.Verdict{Tier: config.TierWarn, Typed: true}, image: notepad},
		{name: "an unknown program's warning: not an everyday reader", live: []RemoteSession{anyDeskIn}, v: classify.Verdict{Tier: config.TierWarn}, image: `C:\Program Files\Foo\foo.exe`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _, log := remoteEngine(t, false, c.live...)
			log.mine = c.mine
			v, plan := judgeRemote(e, c.v, c.image)
			if !c.catch {
				if plan != nil || v.Tier != c.v.Tier || v.Remote != nil {
					t.Fatalf("judged %s (%+v), want it as it was", v.Tier, v.Remote)
				}
				return
			}
			if plan == nil || v.Tier != config.TierCritical || v.Remote == nil || v.Remote.Tool != c.tool || !v.NoStop || v.Yours {
				t.Fatalf("verdict %+v (plan %v), want a critical remote-session catch about %s", v, plan, c.tool)
			}
			// (the program that opened it is never frozen, killed or cut off)
			for _, a := range keepGoing([]config.Action{config.ActionFreeze, config.ActionBlockProgram, config.ActionKill, config.ActionIsolate}, v) {
				if a == config.ActionFreeze || a == config.ActionKill || a == config.ActionBlockProgram || a == config.ActionIsolate {
					t.Errorf("the reader would get %s", a)
				}
			}
		})
	}
}

// A tool's session: its program is frozen (what it started too, never the
// program that opened the bait) and its internet cut; the session lives in
// no system service, so nothing is disconnected.
func TestRemoteCutFreezesTheTool(t *testing.T) {
	e, o, log := remoteEngine(t, false, anyDeskIn)
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	a := &alerts.Alert{ID: "r1", Verdict: v, Baits: []alerts.BaitHit{{Name: "Passwords"}}}
	frozen, blocked := e.cutRemote(a, plan)
	if !slices.Equal(frozen, []uint32{rcTool, rcToolUI}) || slices.Contains(o.suspended, rcReader) {
		t.Errorf("froze %v (all: %v), want AnyDesk's two processes and never Notepad", frozen, o.suspended)
	}
	if !slices.Equal(blocked, []string{anyDesk}) || !slices.Equal(o.cut, frozen) {
		t.Errorf("cut off %v and %v, want AnyDesk's file and its processes", blocked, o.cut)
	}
	if len(log.disconnected) != 0 {
		t.Errorf("disconnected %v: a tool's session is frozen, not disconnected", log.disconnected)
	}
	if !a.Verdict.Remote.Cut || !strings.Contains(a.Summary, "Someone connected through AnyDesk opened Passwords. ABA cut the remote session.") {
		t.Errorf("cut %v, summary %q", a.Verdict.Remote.Cut, a.Summary)
	}
	if !a.Did(config.ActionFreeze) || !strings.Contains(a.Actions[0].Detail, config.RemoteFrozen) {
		t.Errorf("actions %+v", a.Actions)
	}
}

// A session that lives in a system service (Remote Desktop, SSH, Screen
// Sharing, xrdp) is disconnected, that session only: nothing is frozen.
func TestRemoteCutDisconnectsAServiceSession(t *testing.T) {
	for _, s := range []RemoteSession{rdpIn, sshIn} {
		e, o, log := remoteEngine(t, false, s)
		v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
		a := &alerts.Alert{ID: "r2", Verdict: v}
		frozen, blocked := e.cutRemote(a, plan)
		if len(frozen) != 0 || len(blocked) != 0 || len(o.suspended) != 0 || len(log.procsAsked) != 0 {
			t.Errorf("%s: froze %v, cut off %v: a service's session is never frozen", s.Tool, frozen, blocked)
		}
		if len(log.disconnected) != 1 || log.disconnected[0].Tool != s.Tool || log.disconnected[0].Session != s.Session || log.disconnected[0].PID != s.PID {
			t.Errorf("%s: disconnected %+v", s.Tool, log.disconnected)
		}
		if !a.Verdict.Remote.Cut || !a.Verdict.Remote.Hosted {
			t.Errorf("%s: mark %+v", s.Tool, a.Verdict.Remote)
		}
	}
	// (one it couldn't disconnect: said, and the person told to end it)
	e, _, log := remoteEngine(t, false, sshIn)
	log.disconnectErr = errors.New("the program serving it serves every session")
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	a := &alerts.Alert{ID: "r3", Verdict: v}
	e.cutRemote(a, plan)
	if a.Verdict.Remote.Cut || !strings.Contains(a.Summary, "couldn't cut the remote session") || a.Verdict.Remote.Why == "" {
		t.Errorf("mark %+v, summary %q", a.Verdict.Remote, a.Summary)
	}
}

// "Cut a remote session that opens a bait" off: still a loud alert, and
// nothing is cut.
func TestRemoteCutOffAlertsOnly(t *testing.T) {
	e, o, log := remoteEngine(t, true, anyDeskIn)
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if v.Tier != config.TierCritical || plan == nil || !plan.off || !v.Remote.Off {
		t.Fatalf("verdict %s %+v, want a critical alert, alert only", v.Tier, v.Remote)
	}
	a := &alerts.Alert{ID: "r4", Verdict: v}
	frozen, blocked := e.cutRemote(a, plan)
	if len(frozen)+len(blocked)+len(o.suspended)+len(log.disconnected)+len(log.procsAsked) != 0 || a.Verdict.Remote.Cut {
		t.Errorf("cut something with the setting off: %v %v %v", frozen, blocked, log.disconnected)
	}
	if !strings.Contains(a.Summary, "left as it is") {
		t.Errorf("summary %q", a.Summary)
	}
}

// "It was me" holds for the rest of that session: through a short drop
// (the tool frozen and let go, a reconnect), not for the next session.
func TestRemoteSessionContinuity(t *testing.T) {
	e, _, log := remoteEngine(t, false)
	t0 := time.Now()
	e.NoteRemote([]RemoteSession{anyDeskIn}, t0)
	log.mine = []config.RemoteMine{{Tool: "AnyDesk", At: t0.Add(time.Minute)}}
	e.NoteRemote(nil, t0.Add(2*time.Minute))                        // dropped while frozen
	e.NoteRemote([]RemoteSession{anyDeskIn}, t0.Add(4*time.Minute)) // back within the grace
	if _, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`); plan != nil {
		t.Errorf("caught again in the session the person said was theirs")
	}
	e.NoteRemote(nil, t0.Add(5*time.Minute))
	e.NoteRemote([]RemoteSession{anyDeskIn}, t0.Add(time.Hour)) // a new session, later
	if _, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`); plan == nil {
		t.Errorf("a later session was let go by an earlier It was me")
	}
}

// The answers a remote-session catch takes: Keep it cut / End it (kill)
// and It was me (resume); never It's mine, which would trust Notepad for
// what someone else did with it.
func TestRemoteCatchAnswers(t *testing.T) {
	st := config.NewState()
	st.Frozen = []config.FrozenProcess{{PID: rcTool, CreateTime: 1, AlertID: "held"}}
	base := func(id string, m classify.RemoteMark) *alerts.Alert {
		return &alerts.Alert{ID: id, Status: "open", Kind: alerts.KindRead, Process: &alerts.Process{Image: `C:\Windows\System32\notepad.exe`},
			Verdict: classify.Verdict{Tier: config.TierCritical, Remote: &m}}
	}
	for _, c := range []struct {
		a    *alerts.Alert
		want []string
	}{
		{base("held", classify.RemoteMark{Tool: "AnyDesk", Cut: true}), []string{"kill", "resume"}},
		{base("rdp", classify.RemoteMark{Tool: "Remote Desktop", Hosted: true, Cut: true}), []string{"kill", "resume"}},
		{base("off", classify.RemoteMark{Tool: "AnyDesk", Off: true}), []string{"resume"}},
	} {
		if got := alerts.Answers(c.a, st); !slices.Equal(got, c.want) {
			t.Errorf("%s: answers %v, want %v", c.a.ID, got, c.want)
		}
		if alerts.Trustable(c.a) {
			t.Errorf("%s: It's mine offered", c.a.ID)
		}
	}
}

func TestNoteRemoteMine(t *testing.T) {
	st := config.NewState()
	now := time.Now()
	st.NoteRemoteMine("AnyDesk", "a1", now.Add(-25*time.Hour))
	st.NoteRemoteMine("TeamViewer", "a2", now.Add(-time.Hour))
	st.NoteRemoteMine("anydesk", "a3", now)
	if len(st.RemoteMine) != 2 || st.RemoteMine[1].AlertID != "a3" {
		t.Errorf("RemoteMine %+v: the day-old one and the earlier AnyDesk go, the rest stay", st.RemoteMine)
	}
}

func TestRemoteCatchSkipsLocalDetails(t *testing.T) {
	a := &alerts.Alert{Kind: alerts.KindRead, Process: &alerts.Process{Image: "notepad.exe"}}
	if needsDetails(a, classify.Verdict{Tier: config.TierCritical, Remote: &classify.RemoteMark{Tool: "AnyDesk"}}, []uint32{rcTool}) {
		t.Error("collected details on the person's Notepad")
	}
}

// Two SSH sign-ins from the same place: both are cut (which one opened the
// bait can't be told); one from elsewhere is left (test 2026-12-14, B9).
func TestRemoteCutEndsEverySignInFromThatPlace(t *testing.T) {
	second := sshIn
	second.PID = 91
	other := sshIn
	other.PID, other.From = 92, "203.0.113.9"
	e, _, log := remoteEngine(t, false, sshIn, second, other)
	v, plan := judgeRemote(e, yoursNote(), `/System/Applications/TextEdit.app/Contents/MacOS/TextEdit`)
	a := &alerts.Alert{ID: "r9", Verdict: v}
	e.cutRemote(a, plan)
	var pids []uint32
	for _, s := range log.disconnected {
		pids = append(pids, s.PID)
	}
	if len(pids) != 2 || !hasPID(pids, 90) || !hasPID(pids, 91) {
		t.Errorf("disconnected %v, want 90 and 91", pids)
	}
	if !a.Verdict.Remote.Cut {
		t.Errorf("mark %+v", a.Verdict.Remote)
	}
}

// Round 5: every live session with the keyboard at the remote end is cut,
// not only the one the catch is put down to: a second tool connected
// alongside (AnyDesk plus Remote Desktop) would keep the screen, and could
// answer the alert itself. An SSH session (its own shell) is left alone.
func TestRemoteCutEndsEveryKeyboardSession(t *testing.T) {
	e, o, log := remoteEngine(t, false, anyDeskIn, rdpIn, sshIn)
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if plan == nil || plan.session.Tool != "AnyDesk" {
		t.Fatalf("plan %+v", plan)
	}
	a := &alerts.Alert{ID: "r9", Verdict: v}
	e.cutRemote(a, plan)
	if !slices.Contains(o.suspended, rcTool) {
		t.Errorf("AnyDesk not frozen: %v", o.suspended)
	}
	if len(log.disconnected) != 1 || log.disconnected[0].Tool != "Remote Desktop" {
		t.Errorf("disconnected %+v, want Remote Desktop's session too (and not SSH)", log.disconnected)
	}
	if !a.Verdict.Remote.Cut {
		t.Errorf("mark %+v", a.Verdict.Remote)
	}
}

// A session the watch can't be sure of (macOS Screen Sharing whose sign-ins
// ABA couldn't read): a bait opened then is an alert that says so, not a
// critical one, nothing is disconnected, and nothing says "cut" (test
// 2026-12-14, Mac round: a failed sign-in left Screen Sharing's server
// running, and a local open read "couldn't cut the remote session").
func TestRemoteUnsureSessionIsNeverCut(t *testing.T) {
	unsure := RemoteSession{Tool: "Screen Sharing", Kind: "remote", From: "192.168.64.1", Hosted: true, PID: 7305, Unsure: true}
	e, o, log := remoteEngine(t, false, unsure)
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if plan == nil || v.Remote == nil || !v.Remote.Unsure || v.Tier != config.TierWarn {
		t.Fatalf("verdict %s %+v, want a warning marked unsure", v.Tier, v.Remote)
	}
	a := &alerts.Alert{ID: "ru", Verdict: v}
	frozen, blocked := e.cutRemote(a, plan)
	if len(frozen)+len(blocked)+len(o.suspended)+len(log.disconnected)+len(log.procsAsked) != 0 || a.Verdict.Remote.Cut {
		t.Errorf("acted on a session nobody may be signed in to: %v %v %v", frozen, blocked, log.disconnected)
	}
	for _, s := range append([]string{a.Title, a.Summary}, v.Reasons...) {
		if strings.Contains(strings.ToLower(s), "cut") {
			t.Errorf("says cut: %q", s)
		}
	}
	if !strings.Contains(a.Summary, "couldn't tell whether anyone had signed in") {
		t.Errorf("summary %q", a.Summary)
	}
	// (someone surely signed in elsewhere comes first)
	e, _, log = remoteEngine(t, false, unsure, sshIn)
	v, plan = judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if v.Tier != config.TierCritical || v.Remote.Unsure || v.Remote.Tool != "sshd" {
		t.Fatalf("with an SSH sign-in too: %s %+v, want the SSH session, critical", v.Tier, v.Remote)
	}
	e.cutRemote(&alerts.Alert{ID: "ru2", Verdict: v}, plan)
	if len(log.disconnected) != 1 || log.disconnected[0].Tool != "sshd" {
		t.Errorf("disconnected %+v, want the SSH session", log.disconnected)
	}
}

// Round 6: a second session of the same kind a system service holds (two
// Remote Desktop sessions on a server) is cut too, each by its own number.
func TestRemoteCutEndsASecondSessionOfTheSameKind(t *testing.T) {
	rdp2 := rdpIn
	rdp2.Session, rdp2.From = rdpIn.Session+1, "203.0.113.77"
	e, _, log := remoteEngine(t, false, rdpIn, rdp2)
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if plan == nil || plan.session.Tool != "Remote Desktop" {
		t.Fatalf("plan %+v", plan)
	}
	e.cutRemote(&alerts.Alert{ID: "r10", Verdict: v}, plan)
	if len(log.disconnected) != 2 || log.disconnected[0].Session == log.disconnected[1].Session {
		t.Fatalf("disconnected %+v, want both sessions", log.disconnected)
	}
}

type wideCut struct{}

func (wideCut) Error() string { return "wide" }
func (wideCut) CutNote() string {
	return "ABA couldn't tell which SSH connection it was and ended all of them for this account"
}

// Round 7: an SSH session cut by ending every connection of the caught
// program's account counts as cut, and the alert says how.
func TestRemoteCutSaysWhenItEndedEveryConnectionOfTheAccount(t *testing.T) {
	e, _, log := remoteEngine(t, false, sshIn)
	log.disconnectErr = wideCut{}
	v, plan := judgeRemote(e, yoursNote(), `C:\Windows\System32\notepad.exe`)
	if plan == nil || plan.session.Tool != "sshd" {
		t.Fatalf("plan %+v", plan)
	}
	a := &alerts.Alert{ID: "r11", Verdict: v}
	e.cutRemote(a, plan)
	if !a.Verdict.Remote.Cut || !strings.Contains(a.Summary, "ABA cut the remote session. ABA couldn't tell which SSH connection it was and ended all of them for this account.") {
		t.Fatalf("mark %+v, summary %q", a.Verdict.Remote, a.Summary)
	}
	if len(log.disconnected) != 1 || log.disconnected[0].Reader == 0 {
		t.Fatalf("disconnected %+v (the caught program not passed on)", log.disconnected)
	}
}
