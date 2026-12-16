package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

// What `aba service restart` uses (variables: the tests stand in for the
// system).
var (
	rsStatus    = svcctl.Status
	rsStartable = svcctl.Startable
	rsWatched   = func() (bool, string) { return watchdog.Status() }
	rsEnsure    = watchdog.Ensure
	rsStop      = func() error { return svcctl.StopFor(config.StopForRestart) }
	rsStart     = svcctl.Start
	rsWait      = time.Sleep
	rsRecord    = offwatch.RestartNotBack
)

// rsRetries: how long the restart waits before each new try at starting
// the service again.
var rsRetries = []time.Duration{3 * time.Second, 10 * time.Second, 20 * time.Second}

// restartService is `aba service restart`: stop the service and start it
// again, never leaving ABA off without a word. Before it stops anything it
// makes sure the service can start again (not switched off in the system's
// services, its program there) and that ABA's stop check is in place (put
// back first if not). The stop is noted as ABA's own restart, back within
// a couple of minutes (package offwatch tells one that isn't). If the
// service won't start again, it tries a few more times, then says so here
func restartService(out io.Writer) error {
	if st, _ := rsStatus(); st == svcctl.NotInstalled {
		return exitf("ABA isn't installed")
	}
	if err := rsStartable(); err != nil {
		return exitf("not restarted: ABA's service isn't set to start again: %v. Nothing was stopped. "+
			"To set this right, run ABA Setup again (it repairs ABA and keeps your settings)", err)
	}
	if ok, what := rsWatched(); !ok {
		if _, err := rsEnsure(); err != nil {
			return exitf("not restarted: ABA's stop check is missing (%s) and couldn't be put back: %v. Nothing was stopped", what, err)
		}
		fmt.Fprintln(out, ui.Dim.Render("ABA's stop check was missing ("+what+"): put back first."))
	}
	if err := rsStop(); err != nil {
		return err
	}
	err := rsStart()
	if errors.Is(err, svcctl.ErrStillStarting) {
		fmt.Fprintln(out, ui.Good.Render(ui.IconOK)+" ABA restarted; it is still starting and finishes by itself in a moment.")
		return nil
	}
	for i := 0; err != nil && i < len(rsRetries); i++ {
		fmt.Fprintln(out, ui.Warn.Render("!")+" ABA didn't start again ("+err.Error()+"): trying again in "+rsRetries[i].String()+".")
		rsWait(rsRetries[i])
		err = rsStart()
	}
	if err == nil {
		fmt.Fprintln(out, ui.Good.Render(ui.IconOK)+" ABA restarted.")
		return nil
	}
	_, _ = rsRecord(false)
	return exitf("ABA IS NOT PROTECTING THIS %s: it was stopped for a restart and didn't start again (%v). "+
		"Start it with `aba start`, or run ABA Setup again (it repairs ABA and keeps your settings)", strings.ToUpper(platform.PC), err)
}
