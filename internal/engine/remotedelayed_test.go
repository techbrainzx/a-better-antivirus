package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Security review 2026-12-14, U04 round 5 (a): a program set to start
// later from within a session (a delay, or a start-up entry written then)
// counts as started in that session, even once the session has ended and
// its hold is over; one with nothing tying it to the session doesn't, and
// the desktop restarted in a session doesn't make everything opened after
// it the session's.
func TestDelayedStartIsTheSessions(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	const stealerPID, shPID = 4321, 500
	stealer := `C:\Users\bob\AppData\Roaming\upd\upd.exe`
	crit := classify.Verdict{Tier: config.TierCritical}
	for _, c := range []struct {
		name    string
		parent  string        // what started it ("": the system)
		parentA time.Duration // when its parent started, from the session's start
		entry   time.Duration // when its start-up entry says it was written (0: none)
		seen    time.Duration // when ABA first saw that entry (0: no record)
		looked  bool          // ABA looked at the start-up entries as the session began
		changed time.Duration // when its own file was last changed (0: not known)
		want    bool
	}{
		{name: "started by a shell from the session after a delay", parent: `C:\Windows\System32\cmd.exe`, parentA: time.Minute, want: true},
		{name: "started by a start-up entry written in the session", entry: 5 * time.Minute, want: true},
		{name: "a start-up entry written before the session", entry: -time.Hour},
		{name: "a start-up entry written after the session ended", entry: 90 * time.Minute},
		// Round 6: the date an entry claims is its writer's to set.
		{name: "a start-up entry first seen in the session, dated before it", entry: -time.Hour, seen: 5 * time.Minute, looked: true, want: true},
		{name: "a start-up entry first seen after the session, dated before it", entry: -24 * time.Hour, seen: 2 * time.Hour, looked: true, want: true},
		{name: "a start-up entry there as the session began", entry: -time.Hour, seen: time.Second, looked: true},
		{name: "a start-up entry first seen after the session, dated after it", entry: 90 * time.Minute, seen: 95 * time.Minute, looked: true},
		{name: "a start-up entry dated before, with no look as the session began", entry: -time.Hour, seen: 5 * time.Minute},
		{name: "a program swapped in under an older entry", entry: -time.Hour, seen: time.Second, looked: true, changed: 5 * time.Minute, want: true},
		{name: "a program changed before the session", entry: -time.Hour, seen: time.Second, looked: true, changed: -time.Hour},
		{name: "started by a shell from before the session", parent: `C:\Windows\System32\cmd.exe`, parentA: -time.Hour},
		{name: "opened from the desktop restarted in the session", parent: `C:\Windows\explorer.exe`, parentA: time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, o, _ := remoteEngine(t, false, anyDeskIn)
			since := time.Now().Add(-3 * time.Hour)
			e.mu.Lock()
			e.remote.since["anydesk"] = since
			e.mu.Unlock()
			born := map[int64]time.Time{
				stealerPID * 10: since.Add(2 * time.Hour), // (long after the session: CreateTime is pid*10)
			}
			o.images[stealerPID] = stealer
			if c.parent != "" {
				o.images[shPID] = c.parent
				o.parents[stealerPID] = []procinfo.Ancestor{{PID: shPID, Image: c.parent, CreateTime: shPID * 10}}
				born[shPID*10] = since.Add(c.parentA)
			}
			remoteBorn = func(ct int64) time.Time { return born[ct] }
			e.mu.Lock()
			e.remote.hooks.StartupEntries = func(img string) []StartupEntry {
				if c.entry != 0 && strings.EqualFold(img, stealer) {
					x := StartupEntry{Claimed: since.Add(c.entry)}
					if c.seen != 0 {
						x.FirstSeen = since.Add(c.seen)
					}
					return []StartupEntry{x}
				}
				return nil
			}
			e.remote.hooks.ImageChanged = func(img string) time.Time {
				if c.changed != 0 && strings.EqualFold(img, stealer) {
					return since.Add(c.changed)
				}
				return time.Time{}
			}
			if c.looked {
				e.remote.looked = map[string]time.Time{"anydesk": since.Add(time.Second)}
			}
			e.mu.Unlock()
			// The session ends, and its hold runs out.
			e.NoteRemote(nil, since.Add(10*time.Minute))
			e.mu.Lock()
			h := e.remote.held["anydesk"]
			h.until = since.Add(13 * time.Minute)
			e.remote.held["anydesk"] = h
			e.mu.Unlock()
			if _, _, _, ok := e.remoteSession(""); ok {
				t.Fatal("still live")
			}
			p := e.outrightInSession(crit, stealerPID, 0, "read", false)
			if (p != nil) != c.want {
				t.Fatalf("caught outright: plan %+v, want %v", p, c.want)
			}
			if p != nil && p.session.Tool != "AnyDesk" {
				t.Fatalf("session %+v", p.session)
			}
			// Not caught outright: the session's own rule judges it as
			// started in it all the same.
			v, plan := e.remoteVerdict(e.classifier, classify.Verdict{Tier: config.TierWarn}, stealer, stealerPID, provenance.Result{}, "read", false)
			if (plan != nil) != c.want || c.want && (v.Tier != config.TierCritical || v.Remote == nil || !strings.Contains(v.Reasons[0], "set to start while someone connected through AnyDesk")) {
				t.Fatalf("verdict %+v plan %+v, want %v", v, plan, c.want)
			}
		})
	}
}

// Round 6: an ended session is kept across a restart of ABA (or of the
// computer), with ABA's look at the start-up entries as it began, so a
// program it set to start later is still the session's after the restart;
// sessions older than a day aren't brought back.
func TestEndedSessionOutlivesARestart(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	const stealerPID = 4321
	stealer := `C:\Users\bob\AppData\Roaming\upd\upd.exe`
	e, _, _ := remoteEngine(t, false)
	since := time.Now().Add(-3 * time.Hour)
	looks := 0
	e.mu.Lock()
	h := *e.remote.hooks
	h.SessionBegan = func() time.Time { looks++; return since.Add(time.Second) }
	e.remote.hooks = &h
	e.mu.Unlock()
	// The session begins (ABA looks at the start-up entries), then ends.
	s := anyDeskIn
	e.NoteRemote([]RemoteSession{s}, since)
	if looks != 1 || !e.lookedAt(since).Equal(since.Add(time.Second)) {
		t.Fatalf("looks %d, looked %v", looks, e.lookedAt(since))
	}
	e.NoteRemote([]RemoteSession{s}, since.Add(5*time.Minute))
	if looks != 1 {
		t.Fatalf("looked again in the same session: %d", looks)
	}
	e.NoteRemote(nil, since.Add(10*time.Minute))
	e.mu.Lock()
	hs := e.remote.held["anydesk"]
	hs.until = since.Add(13 * time.Minute)
	e.remote.held["anydesk"] = hs
	e.mu.Unlock()
	kept, changed := e.PastSessions()
	if len(kept) != 1 || !changed || !kept[0].Looked.Equal(since.Add(time.Second)) {
		t.Fatalf("kept %+v changed %v", kept, changed)
	}
	if _, again := e.PastSessions(); again {
		t.Fatal("changed again with nothing new")
	}
	b, err := json.Marshal(append(kept, PastSession{Session: kept[0].Session, From: since.Add(-100 * time.Hour), To: since.Add(-99 * time.Hour)}))
	if err != nil {
		t.Fatal(err)
	}
	// ABA restarts: a new engine, the sessions read back from the file.
	e2, o2, _ := remoteEngine(t, false)
	var back []PastSession
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	e2.LoadPastSessions(back, time.Now())
	o2.images[stealerPID] = stealer
	remoteBorn = func(int64) time.Time { return since.Add(2 * time.Hour) }
	e2.mu.Lock()
	e2.remote.hooks.StartupEntries = func(img string) []StartupEntry {
		if strings.EqualFold(img, stealer) {
			return []StartupEntry{{Claimed: since.Add(-24 * time.Hour), FirstSeen: since.Add(2 * time.Hour)}}
		}
		return nil
	}
	n := len(e2.remote.past)
	e2.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d sessions back, want 1 (the one over three days old left out)", n)
	}
	got, from, ok := e2.startedInPast(stealerPID, 0)
	if !ok || got.Tool != "AnyDesk" || !from.Equal(since) {
		t.Fatalf("after the restart: %+v %v %v", got, from, ok)
	}
}
