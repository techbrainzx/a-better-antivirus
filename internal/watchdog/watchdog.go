// Package watchdog is the "ABA isn't running" warning: a small check that
// doesn't depend on ABA's own programs, so it still speaks up when the
// service is stopped, removed, or its program was taken away (another
// antivirus quarantining it, say). A dead service sends no alert; this does,
// on the computer.
//
// It's the operating system's own scheduler running the operating system's
// own tools, as the person signed in (no privileges), at sign-in and every
// hour: Windows' Task Scheduler with its script host, a launchd agent with
// the shell on macOS, a systemd user timer with the shell on Linux. It only
// reads the service's state and shows a message. What it runs is kept where
// only administrators can change it (the task, the agent's and the timer's
// files, the script next to ABA's programs), so nobody can turn it into
// something else; anything that can remove it could remove ABA as well.
//
// Its privileged partner is the stop check (stopcheck_<os>.go): the
// system's scheduler runs `aba stop-check` as SYSTEM or root to record when ABA
// stopped (package offwatch). Both are put in place and taken away
// together.
package watchdog

import (
	"fmt"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
)

// Name is what the check is called where the system lists it, next to the
// service's own name.
const Name = "File Access Monitor check"

// Message is the warning's first line.
const Message = "A Better Antivirus isn't protecting this " + platform.PC + "."

// recheck is how long the check waits before saying so: an update or a
// restart stops the service for a moment.
const recheck = 90

// Install puts the check in place (again), and reports what it did.
func Install() (string, error) {
	what, err := install()
	if err != nil {
		return what, err
	}
	if err := installStopCheck(); err != nil {
		return what, fmt.Errorf("the stop check: %w", err)
	}
	return what, nil
}

// Remove takes it away (uninstall).
func Remove() error {
	err := remove()
	if e := removeStopCheck(); err == nil {
		err = e
	}
	return err
}

// Status says whether the check is in place, and if not, what's missing.
func Status() (ok bool, detail string) {
	ok, detail = status()
	if !ok {
		return ok, detail
	}
	if sok, sdetail := stopCheckStatus(); !sok {
		return false, sdetail
	}
	return ok, detail
}

// Ensure puts the check in place if it isn't, or isn't as this version
// makes it (the service calls it at start: installs from before it existed
// get it with their first update).
func Ensure() (changed bool, err error) {
	return ensure(func() bool {
		ok, _ := Status()
		return ok && current() && stopCheckCurrent()
	}, Install)
}

// An installer returning nil doesn't tell us that both checks are in place.
// Ask the scheduler and recheck the installed definitions after the write.
func ensure(verified func() bool, install func() (string, error)) (bool, error) {
	if verified() {
		return false, nil
	}
	if _, err := install(); err != nil {
		return false, err
	}
	if !verified() {
		return false, fmt.Errorf("couldn't verify the stopped warning and stop check after installation")
	}
	return true, nil
}
