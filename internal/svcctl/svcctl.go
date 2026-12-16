// Package svcctl manages ABA's background service: registering it with the
// operating system so it starts at boot, starting and stopping it, and
// telling the running one something.
//
// How is up to the operating system, in svcctl_<os>.go: the service control
// manager on Windows; systemd and launchd are the natural fits on Linux and
// macOS.
package svcctl

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// State is a human-readable service state.
type State string

const (
	NotInstalled State = "not installed"
	Running      State = "running"
	Stopped      State = "stopped"
	Starting     State = "starting"
	Stopping     State = "stopping"
	Unknown      State = "unknown"
)

// Signal is something the CLI tells the running service (see Send).
type Signal int

const (
	// Reload: the configuration changed. Re-read it, then check the baits.
	Reload Signal = iota
	// CheckNow: run the health check now instead of at the next interval.
	CheckNow
	// Released: frozen processes were taken off the record (resumed or killed
	// through the CLI), so let go of the holds on them.
	Released
)

// firstArg is the program a command line starts: its first word, or the
// quoted part if it begins with a quote ("C:\Program Files\x.exe" service run).
func firstArg(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.Index(cmd[1:], `"`); i >= 0 {
			return cmd[1 : 1+i]
		}
		return strings.TrimPrefix(cmd, `"`)
	}
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		return cmd[:i]
	}
	return cmd
}

// expectStop notes, before ABA stops its own service, who asked (package
// offwatch says nothing about ABA's own stops: an update, Setup, a repair,
// uninstalling). A variable: tests stand in for the state file.
var expectStop = config.ExpectStop

// ErrStillStarting is Start's answer when the service was started but is
// still getting ready at the end of the wait (a slow PC: an old disk, an
// antivirus scanning the new files). It isn't a failure: the service is
// installed, set to start with the system, and finishes starting by itself.
var ErrStillStarting = errors.New("ABA is still starting; it finishes by itself in a moment")

// StartWait is how long Start waits for the service to be running. A fast PC
// loses nothing (it polls); a slow one gets ErrStillStarting, not an error.
const StartWait = 120 * time.Second

// Stop stops the service and waits until it's gone (no service: nothing to
// do): a stop ABA asks for itself.
func Stop() error { return StopFor(config.StopByABA) }

// StopFor is Stop, noting who asked: config.StopByPerson for `aba stop`.
func StopFor(why string) error {
	if st, _ := Status(); st != NotInstalled && st != Stopped {
		expectStop(why)
	}
	return stop()
}

// Startable says why the service couldn't be started again if it were
// stopped now (nil: it could): set not to start at all, or its program
// missing. `aba service restart` looks first, so it never stops ABA it
// can't start again.
func Startable() error {
	if err := startBlocked(); err != nil {
		return err
	}
	p, err := Program()
	if err != nil || p == "" {
		return nil // can't tell: the start itself will say
	}
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("its program is missing (%s)", p)
	}
	return nil
}
