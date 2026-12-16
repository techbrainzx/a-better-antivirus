package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Security review 2026-12-14, U04: in a remote-control or Remote Desktop
// session, a command typed at a terminal and a program started after the
// session began (nothing vouching for it) are remote-session catches, and
// the reader is frozen too. In SSH a typed command keeps its own rules; a
// program running since before the session, "It was me" and the alert-only
// switch work as before.
func TestRemoteKeyboardCounts(t *testing.T) {
	cmd := `C:\Windows\System32\cmd.exe`
	zip := `C:\Program Files\7-Zip\7z.exe`
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	var born time.Time
	remoteBorn = func(int64) time.Time { return born }
	typed := classify.Verdict{Tier: config.TierWarn, Typed: true}
	warn := classify.Verdict{Tier: config.TierWarn}
	info := classify.Verdict{Tier: config.TierInfo}
	for _, c := range []struct {
		name  string
		live  RemoteSession
		v     classify.Verdict
		image string
		born  time.Duration // started this long after the session began (negative: before)
		mine  bool
		off   bool
		catch string // "": none; else words the reason starts with
	}{
		{name: "typed in an AnyDesk session", live: anyDeskIn, v: typed, image: cmd, catch: "it was typed at a terminal"},
		{name: "typed in a Remote Desktop session", live: rdpIn, v: typed, image: cmd, catch: "it was typed at a terminal"},
		{name: "typed in an SSH session", live: sshIn, v: typed, image: cmd},
		{name: "typed, It was me", live: anyDeskIn, v: typed, image: cmd, mine: true},
		{name: "a program started during the session", live: anyDeskIn, v: warn, image: zip, born: time.Minute, catch: "it was started after"},
		{name: "an installed program started during it, only noted otherwise", live: rdpIn, v: info, image: zip, born: time.Minute, catch: "it was started after"},
		{name: "a program running since before the session", live: anyDeskIn, v: warn, image: zip, born: -time.Hour},
		{name: "a program started during an SSH session", live: sshIn, v: warn, image: zip, born: time.Minute},
		{name: "a program you trust by a rule", live: anyDeskIn, v: classify.Verdict{Tier: config.TierInfo, ByRule: true}, image: zip, born: time.Minute},
		{name: "a coding agent", live: anyDeskIn, v: classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code"}, image: zip, born: time.Minute},
		{name: "alert only (Advanced): an alert, nothing stopped, the session left", live: anyDeskIn, v: typed, image: cmd, off: true, catch: "it was typed at a terminal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _, log := remoteEngine(t, c.off, c.live)
			since := e.remote.since[strings.ToLower(c.live.Tool)]
			born = since.Add(c.born)
			if c.mine {
				log.mine = []config.RemoteMine{{Tool: c.live.Tool, At: time.Now().Add(time.Second)}}
			}
			v, plan := e.remoteVerdict(e.classifier, c.v, c.image, 4321, provenance.Result{Signed: true, Valid: true, Signer: "Igor Pavlov"}, "read", false)
			if c.catch == "" {
				if plan != nil || v.Tier != c.v.Tier || v.Remote != nil {
					t.Fatalf("judged %s (%+v), want it as it was", v.Tier, v.Remote)
				}
				return
			}
			if plan == nil || v.Tier != config.TierCritical || v.Remote == nil || v.Remote.Tool != c.live.Tool || v.Remote.Off != c.off {
				t.Fatalf("verdict %+v (plan %v), want a critical remote-session catch", v, plan)
			}
			if c.off {
				// Alert only, in every preset (round 2): Strict's response
				// would otherwise isolate the computer and lose the session.
				for _, preset := range []string{"balanced", "strict"} {
					cfg := config.Default()
					cfg.ApplyPreset(preset)
					for _, a := range keepGoing(cfg.ActionsFor(v.Tier), v) {
						switch a {
						case config.ActionFreeze, config.ActionKill, config.ActionBlockProgram, config.ActionIsolate, config.ActionDisableAdapters:
							t.Fatalf("alert only, %s: still %s", preset, a)
						}
					}
				}
				if !strings.HasPrefix(v.Reasons[0], c.catch) {
					t.Fatalf("reason %q", v.Reasons[0])
				}
				return
			}
			if v.NoStop || v.Typed || plan.reader != 0 || !strings.HasPrefix(v.Reasons[0], c.catch) {
				t.Fatalf("the reader should be stopped too, with the reason %q: %+v", c.catch, v)
			}
			if acts := keepGoing([]config.Action{config.ActionFreeze}, v); len(acts) != 1 {
				t.Fatalf("the reader isn't frozen: %v", acts)
			}
		})
	}
	// Who's connected with the keyboard at the remote end.
	if e, _, _ := remoteEngine(t, false, sshIn); e.RemoteKeysLive() {
		t.Fatal("SSH counted for the real-data guard")
	}
	if e, _, _ := remoteEngine(t, false, rdpIn); !e.RemoteKeysLive() {
		t.Fatal("Remote Desktop didn't count for the real-data guard")
	}
}

// "Anyone still connected" (It was me, trust, resume): an always-on
// management agent counts while it shows as a session, even unsure; one
// installed but quiet doesn't (no session); Screen Sharing whose sign-in
// can't be read counts, as before. respond's liveOf is the same
// rule.
func TestRemoteKeysLiveCountsUnsureSessions(t *testing.T) {
	agent := RemoteSession{Tool: "Pulseway", Kind: "remote", PID: rcTool, Image: anyDesk, Unsure: true}
	sharing := RemoteSession{Tool: "Screen Sharing", Kind: "remote", From: "192.168.64.1", Hosted: true, PID: 7305, Unsure: true}
	if e, _, _ := remoteEngine(t, false, agent); !e.RemoteKeysLive() {
		t.Error("an always-on agent showing as a session didn't count")
	}
	if e, _, _ := remoteEngine(t, false); e.RemoteKeysLive() {
		t.Error("nothing showing (an agent installed but quiet) counted")
	}
	if e, _, _ := remoteEngine(t, false, sharing); !e.RemoteKeysLive() {
		t.Error("Screen Sharing whose sign-in can't be read didn't count")
	}
}
