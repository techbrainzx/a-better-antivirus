package offwatch

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// update runs decide on the record in the state file, at this moment.
func update(canTell bool, decide func(w *config.OffWatch, n Now) *config.OffGap) (*config.OffGap, error) {
	var tell *config.OffGap
	err := config.UpdateState(func(st *config.State) error {
		if st.Off == nil {
			st.Off = &config.OffWatch{}
		}
		n := Now{At: time.Now(), Boot: BootTime(), CanTell: canTell, Clock: ClockNow(), Hung: lastHang(HangFile())}
		a := readAlive(AliveFile())
		n.Beat, n.BeatClock = lastSign(st.Heartbeat, a, n.Boot)
		n.Sign = st.Heartbeat
		if a != nil && a.At.After(n.Sign) {
			n.Sign = a.At
		}
		tell = decide(st.Off, n)
		return nil
	})
	if err != nil {
		return nil, err // no durable claim, so don't send a duplicate on retry
	}
	return tell, nil
}

// ServiceStarted is the service starting (see Started). A last run ended
// by systemd's own watchdog is a restart for a hang (svcctl.LastEnd).
func ServiceStarted(canTell bool) (*config.OffGap, error) {
	if why, at := lastEnd(); why == "watchdog" && !at.IsZero() {
		WatchdogRestart(HangFile(), at)
	}
	return update(canTell, func(w *config.OffWatch, n Now) *config.OffGap {
		// (Only after the computer started again, and only where the
		// system doesn't say when it goes down: the record is read then.)
		if !w.Since.IsZero() && !w.ShutdownKnown && !sameBoot(w.Boot, n.Boot) {
			n.ShutAt = lastShutdown(n.Boot)
		}
		return Started(w, n)
	})
}

// ServiceStopped is the service stopping cleanly (see StoppedNow); known:
// this system says when it's going down.
func ServiceStopped(shutdown, known bool) error {
	_, err := update(false, func(w *config.OffWatch, n Now) *config.OffGap {
		StoppedNow(w, n, shutdown, known)
		return nil
	})
	return err
}

// ServiceCheck is the running service's look at whether it still starts
// with the computer (see Check).
func ServiceCheck(canTell bool) (*config.OffGap, error) {
	enabled, err := svcctl.Enabled()
	if err != nil {
		return nil, err
	}
	return update(canTell, func(w *config.OffWatch, n Now) *config.OffGap { return Check(w, n, Running, enabled) })
}

// RestartNotBack is `aba service restart` giving up on starting the service
// again (see NotBack): what it returns is the message to send now.
func RestartNotBack(canTell bool) (*config.OffGap, error) { return update(canTell, NotBack) }

// PersonStops is `aba stop`, before it stops the service (see Person).
func PersonStops(canTell bool) (*config.OffGap, error) { return update(canTell, Person) }

// lastEnd is svcctl.LastEnd (tests stand in for it).
var lastEnd = svcctl.LastEnd

// hungNote and killErr: what the stop check's last look did about a hung
// service (logged by RunCheck).
var (
	hungNote string
	killErr  error
)

// look is the stop check's one look: the service's state, and what to say.
func look(canTell bool) (tell *config.OffGap, due time.Time, err error) {
	st, err := svcctl.Status()
	if err != nil {
		return nil, time.Time{}, err
	}
	svc, enabled, err := observation(st, svcctl.Enabled)
	if err != nil {
		return nil, time.Time{}, err
	}
	responding := false
	if svc == Running {
		// Running, but stuck (round 6): ended first, if allowed, so that
		// its service manager starts it again (and lets go of what it
		// holds, the state file's lock among them).
		// (Restarted, it's told as it starts again: Started, Now.Hung. Left
		// as it is, it's told now, once.)
		if since, hung := hungSince(readAlive(AliveFile()), time.Now()); hung {
			svc, hungNote, killErr = endHung(HangFile(), HangTryFile(), since, time.Now(), svcctl.KillHung)
		} else {
			responding = true
		}
	}
	tell, err = update(canTell, func(w *config.OffWatch, n Now) *config.OffGap {
		if responding {
			Responding(w, n.At)
		}
		g := Check(w, n, svc, enabled)
		if g == nil && svc != Running {
			due = Due(w, n)
		}
		return g
	})
	return tell, due, err
}

// endHung ends the service stuck since since, if a restart is allowed
// this hour (file: HangFile), with kill (svcctl.KillHung), and says what
// the service is now: Running (ended, or a try that didn't end it, to be
// tried again), Hung (HangRestarts restarts this hour already: left as it
// is) or Unended (HangRestarts tries this hour didn't end it: left as it
// is, and told so). note says what was done.
//
// A restart is counted only once its process has ended. A try that didn't
// end it (a debugger holding it) is counted on its own (tries: HangTryFile)
// and never told as a restart (final Windows run, line 19: three such
// tries read as "restarted three times within an hour", and nothing had
// restarted).
func endHung(file, tries string, since, now time.Time, kill func() error) (svc Service, note string, err error) {
	at := since.Format(time.RFC3339)
	if !HangRestartAllowed(file, now) {
		n := len(readHangs(file, now))
		return Hung, fmt.Sprintf("the service gave no sign of life since %s, and was restarted %d times this hour already: left as it is", at, n), nil
	}
	if !HangRestartAllowed(tries, now) {
		return Unended, fmt.Sprintf("the service gave no sign of life since %s, and %d tries this hour to end it didn't: left as it is", at, len(readHangs(tries, now))), nil
	}
	if err = kill(); err != nil {
		n := recordHang(tries, readHangs(tries, now), now)
		if n >= HangRestarts {
			return Unended, fmt.Sprintf("the service gave no sign of life since %s: tried to end it so that the system starts it again, but it didn't end (%d tries this hour): left as it is", at, n), err
		}
		return Running, fmt.Sprintf("the service gave no sign of life since %s: tried to end it so that the system starts it again, but it didn't end (try %d of %d this hour; not a restart)", at, n, HangRestarts), err
	}
	_, n := NoteHangRestart(file, now)
	return Running, fmt.Sprintf("the service gave no sign of life since %s: ended so that the system starts it again (%d of %d this hour)", at, n, HangRestarts), nil
}

// A failed query mustn't clear a previous disabled warning. A confirmed
// stop or removal needs no startup setting (the service may be gone).
func observation(st svcctl.State, enabled func() (bool, error)) (Service, bool, error) {
	switch st {
	case svcctl.Stopped:
		return NotRunning, false, nil
	case svcctl.NotInstalled:
		return Removed, false, nil
	case svcctl.Running, svcctl.Starting, svcctl.Stopping:
		on, err := enabled()
		return Running, on, err
	default:
		return 0, false, fmt.Errorf("couldn't determine the service state (%s)", st)
	}
}

// waitForRestart waits once, only when a restart could still be in
// progress. A clock change cannot turn this into an unbounded delay.
func waitForRestart(due time.Time) bool {
	wait := time.Until(due)
	if due.IsZero() || wait <= -time.Minute {
		return false
	}
	time.Sleep(min(max(wait, 0)+5*time.Second, grace+15*time.Second))
	return true
}

// RunCheck is the stop check (`aba stop-check`): run by the system as
// SYSTEM or root, when the computer starts, now and then, and on Windows as
// soon as the service stops. A stop it sees within a restart's moment is
// looked at again once that has passed. It says nothing on screen.
func RunCheck(logf func(string, ...any)) error {
	if _, err := os.Stat(paths.StateFile()); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil // not installed (or being uninstalled): nothing to watch
	}
	tell, due, err := look(false)
	if hungNote != "" {
		logf("%s", hungNote)
		if killErr != nil {
			logf("ending the hung service: %v", killErr)
		}
	}
	if err != nil {
		return err
	}
	// A stop seen within a restart's moment: looked at again once it's that
	// old (not a whole moment from now: a stop the check saw late is told at
	// once, so every stop is said within about two minutes).
	if tell == nil && waitForRestart(due) {
		if tell, _, err = look(false); err != nil {
			return err
		}
	}
	return nil
}
