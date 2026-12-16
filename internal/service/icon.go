package service

import (
	"fmt"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// ABA in the taskbar's corner (docs/tray.md): the service starts the icon
// (aba-app.exe --tray, as the person, without administrator rights) in
// each session someone signs in to, and, when asked for, ABA's window. No
// Run key or scheduled task: the setting is the PC's (an administrator's),
// it holds for everyone who signs in, and it goes with ABA. The icon
// itself goes when it's switched off (it reads that in the public status),
// when ABA is removed, and makes way for a newer copy after an update.

// iconFresh is how soon after signing in the window still opens: a service
// that starts later (an update, a restart) doesn't open it in the middle
// of someone's work.
const iconFresh = 3 * time.Minute

// iconTries is how many times a start is tried for one sign-in (the first
// seconds of a sign-in, Windows may not hand out the person's token yet).
const iconTries = 15

// An icon that dies (it crashed, or something ended it) is started again,
// after a while that grows each time: iconRevive[n] after its n+1th death
// in a row. Past the last, it stays gone until the next sign-in (one that
// can't stay up isn't started over and over). One that ran iconHealthy
// before it died starts the count over.
var iconRevive = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

const iconHealthy = 10 * time.Minute

// An icon that found another already there (one on its way out after an
// update, say) watches that one instead (adopt); with none to be found (it
// went in between) it's tried again after iconThere, doubled each time, up
// to iconThereTries times.
const (
	iconThere      = 3 * time.Second
	iconThereTries = 6
)

// iconRun is an icon the service started: Ended says, once it has ended,
// with what exit code (-1: ended by a signal, or the code is unknown).
type iconRun interface {
	Ended() (ended bool, code int)
	Close()
}

// iconLogon is one sign-in: a session, and when it was signed in to.
type iconLogon struct {
	session uint32
	at      int64 // UnixNano
}

// iconStart is what to start in a session.
type iconStart struct {
	logon        iconLogon
	icon, window bool
}

// iconKeeper remembers, per sign-in, whether the icon was started and the
// window was decided on (opened, or too late), and how many tries failed.
type iconKeeper struct {
	icon, window map[iconLogon]bool
	tries        map[iconLogon]int
	// runs are the icons started, and when; deaths and there count how
	// each ended, again when it's started again.
	runs          map[iconLogon]iconRun
	since         map[iconLogon]time.Time
	deaths, there map[iconLogon]int
	// adopted: the run watched is the icon that was there already (adopt).
	adopted map[iconLogon]bool
	again   map[iconLogon]time.Time
	// logf, if set, hears about icons that ended badly.
	logf func(format string, a ...any)
	// adopt, if set, finds the icon already running in a session (nil:
	// none). The one that kept finding another there watches that one
	// instead: an icon left from before this service started (it was
	// restarted) would otherwise be watched by nobody, and one that died
	// later wouldn't come back until the next sign-in.
	adopt func(session uint32) iconRun
	// app is the app's file the icons were started from (nil: not looked
	// at yet); owed: start them again from the app there now (this service
	// is a new version: see restartOwed).
	app  os.FileInfo
	owed bool
}

func newIconKeeper() *iconKeeper {
	return &iconKeeper{icon: map[iconLogon]bool{}, window: map[iconLogon]bool{}, tries: map[iconLogon]int{},
		runs: map[iconLogon]iconRun{}, since: map[iconLogon]time.Time{}, deaths: map[iconLogon]int{}, there: map[iconLogon]int{},
		again: map[iconLogon]time.Time{}, adopted: map[iconLogon]bool{}}
}

// started: the icon for l was started as r (nil: nothing to watch).
func (k *iconKeeper) started(l iconLogon, r iconRun, now time.Time) {
	if old := k.runs[l]; old != nil && old != r {
		old.Close()
	}
	delete(k.adopted, l)
	if r == nil {
		delete(k.runs, l)
		return
	}
	k.runs[l], k.since[l] = r, now
}

// watch looks at how the icon started for l is doing: one that ended badly
// is put down to be started again later (see iconRevive).
func (k *iconKeeper) watch(l iconLogon, iconOn bool, now time.Time) {
	if r := k.runs[l]; r != nil {
		if ended, code := r.Ended(); ended {
			r.Close()
			delete(k.runs, l)
			k.ended(l, code, iconOn, now)
		}
	}
	if !iconOn {
		delete(k.again, l)
		delete(k.deaths, l)
		delete(k.there, l)
		return
	}
	if at, ok := k.again[l]; ok && !now.Before(at) {
		delete(k.again, l)
		delete(k.icon, l) // started again below
	}
}

func (k *iconKeeper) ended(l iconLogon, code int, iconOn bool, now time.Time) {
	switch {
	case code == session.IconExitLeft || !iconOn:
		delete(k.there, l)
	case k.adopted[l]:
		// The icon that was there already ended (killed, or one on its way
		// out after an update): one of the service's own starts soon, and
		// isn't counted as a crash (its exit code is unknown).
		delete(k.adopted, l)
		delete(k.there, l)
		k.again[l] = now.Add(iconThere)
	case code == session.IconExitThere:
		// (Not IconExitThereOld, 3: a C runtime abort() ends with it too,
		// so it's a crash below. An old icon that meant "there" is just
		// started again: its new copy then sees the other and says so.)
		// The one there is watched at once (mac-pass-5: after a service
		// restart, an icon killed while the service was still trying again
		// came back only on the next try, up to 96 s later); none found
		// (it went in between): tried again.
		if k.adopt != nil {
			if r := k.adopt(l.session); r != nil {
				k.runs[l], k.since[l], k.adopted[l] = r, now, true
				delete(k.there, l)
				k.say("tray: ABA's icon (%d) was running already: watching that one", l.session)
				return
			}
		}
		if n := k.there[l]; n < iconThereTries {
			k.there[l] = n + 1
			k.again[l] = now.Add(iconThere << n)
		}
	default:
		delete(k.there, l)
		if now.Sub(k.since[l]) >= iconHealthy {
			delete(k.deaths, l)
		}
		n := k.deaths[l]
		k.deaths[l] = n + 1
		how := fmt.Sprintf("exit code %d", code)
		if code < 0 {
			how = "it was ended"
		}
		if n < len(iconRevive) {
			k.again[l] = now.Add(iconRevive[n])
			k.say("tray: ABA's icon (%d) stopped (%s): started again in %v", l.session, how, iconRevive[n])
		} else {
			k.say("tray: ABA's icon (%d) stopped (%s), %d times in a row: not started again until the next sign-in", l.session, how, n+1)
		}
	}
}

func (k *iconKeeper) say(format string, a ...any) {
	if k.logf != nil {
		k.logf(format, a...)
	}
}

// plan is what to start now: logons are the sessions in use and when each
// was signed in to; iconOn and windowOn the settings. What it returns is
// marked as done; failed puts a start back for another try.
func (k *iconKeeper) plan(logons map[uint32]time.Time, iconOn, windowOn bool, now time.Time) []iconStart {
	here := map[iconLogon]bool{}
	var out []iconStart
	for s, at := range logons {
		l := iconLogon{session: s, at: at.UnixNano()}
		here[l] = true
		st := iconStart{logon: l}
		k.watch(l, iconOn, now)
		if !iconOn {
			delete(k.icon, l) // switched on again: started again
		} else if !k.icon[l] && k.tries[l] < iconTries {
			st.icon, k.icon[l] = true, true
		}
		if !k.window[l] {
			k.window[l] = true // decided once per sign-in
			age := now.Sub(at)
			st.window = windowOn && age >= -time.Minute && age < iconFresh
		}
		if st.icon || st.window {
			out = append(out, st)
		}
	}
	// Signed out (or switched away from: back again, the icon is started
	// again, and its own single copy per session makes that harmless).
	for _, m := range []map[iconLogon]bool{k.icon, k.window} {
		for l := range m {
			if !here[l] {
				delete(m, l)
			}
		}
	}
	for l := range k.tries {
		if !here[l] {
			delete(k.tries, l)
		}
	}
	for l, r := range k.runs {
		if !here[l] {
			r.Close()
			delete(k.runs, l)
			delete(k.adopted, l)
		}
	}
	for _, m := range []map[iconLogon]int{k.deaths, k.there} {
		for l := range m {
			if !here[l] {
				delete(m, l)
			}
		}
	}
	for _, m := range []map[iconLogon]time.Time{k.since, k.again} {
		for l := range m {
			if !here[l] {
				delete(m, l)
			}
		}
	}
	return out
}

// failed: starting the icon (or the window) for l didn't work: it's tried
// again on the next look, up to iconTries times.
func (k *iconKeeper) failed(l iconLogon, icon, window bool) {
	k.tries[l]++
	if icon {
		delete(k.icon, l)
	}
	if window && k.tries[l] < iconTries {
		delete(k.window, l)
	}
}

// restartOwed reports whether the icons have to be started again from the
// app's file fi: an update put a new aba-app.exe in place of the one they
// run (it's moved aside while it runs, so they keep running the old one),
// or this service is the first start of a new version. The icon watches
// for that itself too, but an icon from before that, or one that missed
// it, would stay on the old version until the person signed out.
func (k *iconKeeper) restartOwed(fi os.FileInfo) bool {
	os.SameFile(fi, fi) // (on Windows: reads the file's identity now, while the path still names it)
	owed := k.owed || (k.app != nil && !os.SameFile(k.app, fi))
	k.app, k.owed = fi, false
	return owed
}

// restartIcons forgets the icons were started: the next plan starts them
// again (the old ones were asked to go).
func (k *iconKeeper) restartIcons() {
	clear(k.icon)
	clear(k.tries)
	clear(k.again)
	clear(k.there)
}

// iconUpdatedLine is what the log says when ABA was updated: the icon starts
// again on the new version only when it's shown (iconOn); a hidden one stays
// hidden.
func iconUpdatedLine(iconOn bool) string {
	if iconOn {
		return "tray: ABA was updated: its icon starts again on the new version"
	}
	return "tray: ABA was updated (its icon is hidden: it stays hidden)"
}
