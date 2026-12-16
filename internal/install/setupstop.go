package install

import (
	"errors"
	"fmt"

	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// StopForSetup stops ABA's running service before setup looks at anything
// of the person's (whom it protects, which browsers and apps they have:
// baits.Plan lists their profile folders), so that a setup of a newer
// version run over an older one is never judged by the older service: an
// older version can't be changed, and its rules call a program it doesn't
// know reading your browsers' folders a stealer (test, 2026-12-14, U1: the
// new Setup's helper was frozen and Setup hung until someone answered).
// The stop is the one an installer makes (svcctl.Stop: expected, no tamper
// alarm). It reports whether it stopped a running service, for setup to
// start it again if it ends early (StartAfterSetup); when the service can't
// be stopped, setup must not go on: the error says so.
func StopForSetup() (stopped bool, err error) {
	st, _ := stopStatus()
	if st == svcctl.NotInstalled || st == svcctl.Stopped {
		return false, nil
	}
	if err := setupStopService(); err != nil {
		return false, fmt.Errorf("ABA's running service couldn't be stopped for setup (%w); nothing was changed. Stop it with `aba stop` and run setup again", err)
	}
	return true, nil
}

// StartAfterSetup starts the service again after setup stopped it
// (StopForSetup) and then ended before its own steps did.
func StartAfterSetup() error {
	if err := startService(); err != nil && !errors.Is(err, svcctl.ErrStillStarting) {
		return err
	}
	return nil
}

// (Variables for the tests.)
var (
	stopStatus       = svcctl.Status
	setupStopService = svcctl.Stop
	startService     = svcctl.Start
)
