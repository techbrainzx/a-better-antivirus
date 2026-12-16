package install

import (
	"errors"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Setup stops a running service (the installer's own stop, no tamper
// alarm), leaves a stopped or missing one alone, and stops when it can't.
func TestStopForSetup(t *testing.T) {
	st, stop := stopStatus, setupStopService
	t.Cleanup(func() { stopStatus, setupStopService = st, stop })
	for _, c := range []struct {
		state   svcctl.State
		stopErr error
		stops   bool
		stopped bool
		fails   bool
	}{
		{svcctl.Running, nil, true, true, false},
		{svcctl.Stopped, nil, false, false, false},
		{svcctl.NotInstalled, nil, false, false, false},
		{svcctl.Running, errors.New("access denied"), true, false, true},
	} {
		called := false
		stopStatus = func() (svcctl.State, error) { return c.state, nil }
		setupStopService = func() error { called = true; return c.stopErr }
		stopped, err := StopForSetup()
		if called != c.stops || stopped != c.stopped || (err != nil) != c.fails {
			t.Errorf("%s (stop error %v): stop called %v, stopped %v, err %v", c.state, c.stopErr, called, stopped, err)
		}
	}
}
