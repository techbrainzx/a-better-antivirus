package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

func TestIconKeeper(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	k := newIconKeeper()
	early := now.Add(-2 * time.Hour) // signed in long before the service looked
	fresh := now.Add(-20 * time.Second)

	// The service starts: the icon in every session, the window nowhere (on
	// or not: nobody just signed in).
	got := k.plan(map[uint32]time.Time{1: early}, true, true, now)
	if len(got) != 1 || !got[0].icon || got[0].window {
		t.Fatalf("start: %+v", got)
	}
	// Nothing new: nothing again.
	if got := k.plan(map[uint32]time.Time{1: early}, true, true, now.Add(3*time.Second)); len(got) != 0 {
		t.Fatalf("again: %+v", got)
	}
	// Someone signs in: the icon and (asked for) the window, once.
	got = k.plan(map[uint32]time.Time{1: early, 2: fresh}, true, true, now)
	if len(got) != 1 || got[0].logon.session != 2 || !got[0].icon || !got[0].window {
		t.Fatalf("sign-in: %+v", got)
	}
	if got := k.plan(map[uint32]time.Time{1: early, 2: fresh}, true, true, now.Add(time.Second)); len(got) != 0 {
		t.Fatalf("sign-in again: %+v", got)
	}
	// The window isn't asked for: only the icon.
	got = k.plan(map[uint32]time.Time{3: fresh}, true, false, now)
	if len(got) != 1 || !got[0].icon || got[0].window {
		t.Fatalf("no window: %+v", got)
	}
	// The icon switched off, then on: started again in the sessions there.
	if got := k.plan(map[uint32]time.Time{3: fresh}, false, false, now); len(got) != 0 {
		t.Fatalf("off: %+v", got)
	}
	got = k.plan(map[uint32]time.Time{3: fresh}, true, false, now)
	if len(got) != 1 || !got[0].icon {
		t.Fatalf("on again: %+v", got)
	}
	// Signing out and in again in a session of the same number is a new sign-in.
	later := now.Add(time.Hour)
	got = k.plan(map[uint32]time.Time{3: later.Add(-5 * time.Second)}, true, true, later)
	if len(got) != 1 || !got[0].icon || !got[0].window {
		t.Fatalf("new sign-in, same session: %+v", got)
	}
	// Forgotten once gone.
	k.plan(map[uint32]time.Time{}, true, true, later)
	if len(k.icon) != 0 || len(k.window) != 0 || len(k.tries) != 0 {
		t.Fatalf("left: %+v", k)
	}
}

// A start that fails (Windows not ready with the person's token yet) is
// tried again, a limited number of times; the window only while the
// sign-in is fresh.
func TestIconKeeperRetries(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	k := newIconKeeper()
	in := map[uint32]time.Time{1: now.Add(-time.Second)}
	tries := 0
	for i := 0; i < 40; i++ {
		at := now.Add(time.Duration(i) * 3 * time.Second)
		for _, st := range k.plan(in, true, true, at) {
			if st.icon {
				tries++
			}
			if st.window && at.Sub(now) >= iconFresh {
				t.Fatalf("window opened %v after sign-in", at.Sub(now))
			}
			k.failed(st.logon, st.icon, st.window)
		}
	}
	if tries != iconTries {
		t.Fatalf("%d tries, want %d", tries, iconTries)
	}
}

// An update puts a new aba-app.exe in place (the running one is moved
// aside): the icons, still running the old one, are started again from the
// new file; and so on the first start of a new version of the service.
func TestIconRestartsAfterAnUpdate(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "aba-app.exe")
	stat := func() os.FileInfo {
		fi, err := os.Stat(app)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	os.WriteFile(app, []byte("v1"), 0o755)
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	k := newIconKeeper()
	if k.restartOwed(stat()) {
		t.Fatal("first look: nothing to restart")
	}
	k.plan(map[uint32]time.Time{1: now.Add(-time.Hour)}, true, false, now)
	if k.restartOwed(stat()) {
		t.Fatal("the same file: nothing to restart")
	}
	// the update: the old file moved aside, the new one copied in
	if err := os.Rename(app, app+".old-1"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(app, []byte("v2"), 0o755)
	if !k.restartOwed(stat()) {
		t.Fatal("a new app: the icon isn't started again")
	}
	k.restartIcons()
	if got := k.plan(map[uint32]time.Time{1: now.Add(-time.Hour)}, true, false, now); len(got) != 1 || !got[0].icon || got[0].window {
		t.Fatalf("after the update: %+v", got)
	}
	if k.restartOwed(stat()) {
		t.Fatal("restarted once only")
	}
	// a service that's a new version: once, at its first look
	k = newIconKeeper()
	k.owed = true
	if !k.restartOwed(stat()) || k.restartOwed(stat()) {
		t.Fatal("new version: the icon starts again once")
	}
}

// fakeRun is an icon that ends when told to, with a code.
type fakeRun struct {
	over   bool
	code   int
	closed bool
}

func (r *fakeRun) Ended() (bool, int) { return r.over, r.code }
func (r *fakeRun) Close()             { r.closed = true }

// An icon that dies is started again, later each time, and not forever; one
// that goes on purpose (hidden, switched off, updated) isn't.
func TestIconRevive(t *testing.T) {
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	k := newIconKeeper()
	var said []string
	k.logf = func(f string, a ...any) { said = append(said, f) }
	at := map[uint32]time.Time{1: now.Add(-time.Hour)}
	start := func(when time.Time) *fakeRun {
		t.Helper()
		got := k.plan(at, true, false, when)
		if len(got) != 1 || !got[0].icon {
			t.Fatalf("%v: no start: %+v", when.Sub(now), got)
		}
		r := &fakeRun{}
		k.started(got[0].logon, r, when)
		return r
	}
	none := func(when time.Time) {
		t.Helper()
		if got := k.plan(at, true, false, when); len(got) != 0 {
			t.Fatalf("%v: started: %+v", when.Sub(now), got)
		}
	}

	r := start(now)
	none(now.Add(3 * time.Second))
	// Killed: started again after 10 s, not before.
	r.over, r.code = true, -1
	when := now.Add(time.Minute)
	none(when)
	if !r.closed {
		t.Fatal("the ended run wasn't let go")
	}
	none(when.Add(9 * time.Second))
	when = when.Add(10 * time.Second)
	r = start(when)
	// Each death in a row waits longer; past the last, never again.
	for i := 1; i < len(iconRevive); i++ {
		r.over, r.code = true, 2
		when = when.Add(time.Second)
		none(when)
		none(when.Add(iconRevive[i] - time.Second))
		when = when.Add(iconRevive[i])
		r = start(when)
	}
	r.over, r.code = true, 1
	when = when.Add(time.Second)
	none(when)
	none(when.Add(time.Hour))
	if len(said) != len(iconRevive)+1 {
		t.Fatalf("logged %d times: %q", len(said), said)
	}

	// A new sign-in starts over; one that ran a good while before it died
	// starts the count over too.
	at = map[uint32]time.Time{1: when.Add(2 * time.Hour)}
	when = when.Add(2 * time.Hour)
	r = start(when)
	for i := 0; i < len(iconRevive)+2; i++ {
		when = when.Add(iconHealthy)
		r.over, r.code = true, -1
		none(when)
		when = when.Add(iconRevive[0])
		r = start(when)
	}

	// Gone on purpose (exit 0): not started again.
	r.over, r.code = true, 0
	none(when.Add(time.Second))
	none(when.Add(time.Hour))

	// Another icon was there already: tried again a few times, sooner.
	at = map[uint32]time.Time{2: when}
	r = start(when)
	for i := 0; i < iconThereTries; i++ {
		r.over, r.code = true, session.IconExitThere
		when = when.Add(time.Second)
		none(when)
		when = when.Add(iconThere << i)
		r = start(when)
	}
	r.over, r.code = true, session.IconExitThere
	none(when.Add(time.Second))
	none(when.Add(time.Hour))

	// Exit code 3 is a C runtime abort() (and what icons before 2026-12-09
	// said for "there"): a crash, started again like one.
	at = map[uint32]time.Time{4: when}
	r = start(when)
	r.over, r.code = true, session.IconExitThereOld
	when = when.Add(time.Second)
	none(when)
	none(when.Add(iconRevive[0] - 2*time.Second))
	when = when.Add(iconRevive[0])
	r = start(when)
	if k.deaths[iconLogon{session: 4, at: at[4].UnixNano()}] != 1 {
		t.Fatalf("abort not counted as a crash: %+v", k.deaths)
	}

	// Switched off while it's down: not started again; signed out: let go.
	at = map[uint32]time.Time{3: when}
	r = start(when)
	r.over, r.code = true, -1
	if got := k.plan(at, false, false, when.Add(time.Second)); len(got) != 0 {
		t.Fatalf("off: %+v", got)
	}
	r = start(when.Add(2 * time.Minute)) // on again: a new start, at once
	k.plan(map[uint32]time.Time{}, true, false, when.Add(3*time.Minute))
	if !r.closed || len(k.runs) != 0 || len(k.deaths) != 0 || len(k.again) != 0 || len(k.since) != 0 {
		t.Fatalf("left after sign-out: %+v", k)
	}
}

// The icon kept finding another there (one left from before the service
// was restarted): that one is watched from then on, and started again
// once it dies, as one the service started would be (the VM: killed after
// a service restart, it never came back).
func TestIconAdoptsTheIconThere(t *testing.T) {
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	k := newIconKeeper()
	other := &fakeRun{}
	var asked []uint32
	k.adopt = func(s uint32) iconRun { asked = append(asked, s); return other }
	at := map[uint32]time.Time{4: now.Add(-time.Hour)}
	start := func(when time.Time) *fakeRun {
		t.Helper()
		got := k.plan(at, true, false, when)
		if len(got) != 1 || !got[0].icon {
			t.Fatalf("%v: no start: %+v", when.Sub(now), got)
		}
		r := &fakeRun{}
		k.started(got[0].logon, r, when)
		return r
	}
	when := now
	r := start(when)
	// The first copy finds the other there: that one is watched at once
	// (mac-pass-5: no tries first, during which a killed icon stayed gone).
	r.over, r.code = true, session.IconExitThere
	when = when.Add(time.Second)
	if got := k.plan(at, true, false, when); len(got) != 0 {
		t.Fatalf("started while the other runs: %+v", got)
	}
	if len(asked) != 1 || asked[0] != 4 {
		t.Fatalf("the other icon wasn't looked for in session 4: %v", asked)
	}
	if got := k.plan(at, true, false, when.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("started while the other runs: %+v", got)
	}
	// It's killed: started again within iconThere (not counted as a crash).
	when = when.Add(time.Hour)
	other.over, other.code = true, -1
	if got := k.plan(at, true, false, when); len(got) != 0 {
		t.Fatalf("started at once: %+v", got)
	}
	if !other.closed {
		t.Fatal("the other icon's handle wasn't let go")
	}
	r = start(when.Add(iconThere))
	if k.deaths[iconLogon{session: 4, at: at[4].UnixNano()}] != 0 {
		t.Fatal("the adopted icon's end was counted as a crash")
	}
	// The service's own icon is watched as usual: killed, back 10 s later.
	when = when.Add(iconThere + time.Hour)
	r.over, r.code = true, -1
	k.plan(at, true, false, when)
	if got := k.plan(at, true, false, when.Add(iconRevive[0]-time.Second)); len(got) != 0 {
		t.Fatalf("own icon started before its revive delay: %+v", got)
	}
	start(when.Add(iconRevive[0]))

	// None there after all (it went in between): nothing to watch, and no
	// start storm either.
	k2 := newIconKeeper()
	k2.adopt = func(uint32) iconRun { return nil }
	k = k2
	when = now
	r = start(when)
	for i := 0; i < iconThereTries; i++ {
		r.over, r.code = true, session.IconExitThere
		when = when.Add(time.Second)
		k.plan(at, true, false, when)
		when = when.Add(iconThere << i)
		r = start(when)
	}
	r.over, r.code = true, session.IconExitThere
	if got := k.plan(at, true, false, when.Add(time.Hour)); len(got) != 0 || len(k.runs) != 0 {
		t.Fatalf("after none was found: %+v, runs %d", got, len(k.runs))
	}
}

// mac-pass-4: the log promised the icon would start again even when it was
// hidden.
func TestIconUpdatedLineSaysHiddenStaysHidden(t *testing.T) {
	if got := iconUpdatedLine(true); !strings.Contains(got, "starts again on the new version") {
		t.Errorf("shown icon: %q", got)
	}
	if got := iconUpdatedLine(false); strings.Contains(got, "starts again") || !strings.Contains(got, "hidden") {
		t.Errorf("hidden icon: %q", got)
	}
}
