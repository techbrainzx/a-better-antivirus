package cli

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Test 2026-12-14 (U1): the new Setup's helper listed the person's browser
// profiles (baits.Plan) while the older version's service still ran, which
// froze it as a stealer and hung Setup. Setup stops the running service
// first, and looks at nothing of the person's before that; when it can't
// stop it, it looks at nothing at all.
func TestSetupStopsTheServiceBeforeLookingAtAnything(t *testing.T) {
	var order []string
	stop, person, plan := setupStop, setupPerson, setupPlan
	t.Cleanup(func() { setupStop, setupPerson, setupPlan = stop, person, plan })
	setupStop = func() (bool, error) { order = append(order, "stop"); return true, nil }
	setupPerson = func(string) (install.Choice, error) {
		order = append(order, "person")
		return install.Choice{User: config.UserInfo{Name: "bob"}}, nil
	}
	setupPlan = func(config.UserInfo) []baits.Availability { order = append(order, "plan"); return nil }
	if _, _, stopped, err := setupLooks(""); err != nil || !stopped {
		t.Fatalf("stopped %v, %v", stopped, err)
	}
	if got := strings.Join(order, ","); got != "stop,person,plan" {
		t.Fatalf("order %s: something of the person's was looked at before the service stopped", got)
	}
	order = nil
	setupStop = func() (bool, error) { order = append(order, "stop"); return false, errors.New("access denied") }
	if _, _, _, err := setupLooks(""); err == nil || len(order) != 1 {
		t.Fatalf("the service couldn't be stopped: %v, then %v", err, order)
	}
}

// Round 4: the guided setup (and `aba configure`) starts the service again
// right after it has looked, before it waits for any answer; a setup that
// asks nothing (--yes) goes straight to its steps.
func TestSetupDoesNotKeepABAOffWhileItAsks(t *testing.T) {
	var order []string
	stop, person, plan, start, guard := setupStop, setupPerson, setupPlan, setupStart, startSetupGuard
	t.Cleanup(func() {
		setupStop, setupPerson, setupPlan, setupStart, startSetupGuard = stop, person, plan, start, guard
		setupStopped = false
	})
	startSetupGuard = func() { order = append(order, "guard") }
	setupStop = func() (bool, error) { order = append(order, "stop"); return true, nil }
	setupPerson = func(string) (install.Choice, error) { order = append(order, "person"); return install.Choice{}, nil }
	setupPlan = func(config.UserInfo) []baits.Availability { order = append(order, "plan"); return nil }
	setupStart = func() error { order = append(order, "start"); return nil }
	if _, _, stopped, err := setupBegin("", true); err != nil || stopped || strings.Join(order, ",") != "stop,person,plan,guard,start" || !setupStopped {
		t.Fatalf("asks: stopped %v, %v, %v", stopped, err, order)
	}
	order = nil
	if _, _, stopped, err := setupBegin("", false); err != nil || !stopped || strings.Join(order, ",") != "stop,person,plan,guard" {
		t.Fatalf("--yes: stopped %v, %v, %v", stopped, err, order)
	}
	order = nil
	setupStart = func() error { order = append(order, "start"); return errors.New("no") }
	if _, _, stopped, _ := setupBegin("", true); !stopped {
		t.Fatalf("a failed start is told as started")
	}
}

// Re-check 4 (item 6): once setup stopped the service, it comes back on
// every way setup ends. A failed step after the restart: the deferred start
// is armed by the first stop. A kill or Ctrl-C: the guard, a helper in its
// own process group that starts the service once setup's end of its pipe
// closes. Either starts it only when it is installed and stopped.
func TestSetupBringsABABackHoweverItEnds(t *testing.T) {
	var started int
	start := func() error { started++; return nil }
	for _, c := range []struct {
		st   svcctl.State
		want bool
	}{{svcctl.Stopped, true}, {svcctl.Running, false}, {svcctl.NotInstalled, false}} {
		started = 0
		got := startIfStopped(func() (svcctl.State, error) { return c.st, nil }, start)
		if got != c.want || (started == 1) != c.want {
			t.Errorf("%s: started %v (%d)", c.st, got, started)
		}
	}
	if startIfStopped(func() (svcctl.State, error) { return svcctl.Stopped, errors.New("no") }, start) {
		t.Error("started on an unknown state")
	}
	// The guard really waits for its pipe and then ends (no service here:
	// a fake status). Its command is hidden and takes no arguments.
	c := setupGuardCmd()
	if !c.Hidden || c.Use != "setup-guard" {
		t.Fatalf("guard command: %+v", c)
	}
}

// Re-check 5 (M11): setup that stopped ABA's service and then failed, at a
// step or before its steps, starts it again; one whose steps ended well
// leaves that to them; one that never stopped it starts nothing.
func TestSetupRestartsABAAfterAFailedStep(t *testing.T) {
	status, start, stopped, ran := setupStatus, setupStart, setupStopped, setupRan
	t.Cleanup(func() { setupStatus, setupStart, setupStopped, setupRan = status, start, stopped, ran })
	var started int
	setupStatus = func() (svcctl.State, error) { return svcctl.Stopped, nil }
	setupStart = func() error { started++; return nil }
	for _, c := range []struct {
		name         string
		stopped, ran bool
		err          error
		want         int
	}{
		{"a step failed", true, true, errors.New("a step failed"), 1},
		{"ended before its steps", true, false, nil, 1},
		{"its steps ended well", true, true, nil, 0},
		{"never stopped it", false, false, errors.New("no"), 0},
	} {
		started = 0
		setupStopped, setupRan = c.stopped, c.ran
		err := c.err
		setupRestart(&err)
		if started != c.want {
			t.Errorf("%s: started %d times, want %d", c.name, started, c.want)
		}
	}
}

// Re-check 5 (M11): `aba configure` really arms it: it stopped the service,
// then couldn't read the settings: the service is started again.
func TestConfigureThatFailsStartsABAAgain(t *testing.T) {
	saved := []any{elevated, setupStop, setupPerson, setupPlan, setupStart, setupStatus, setupLoadConfig, startSetupGuard, setupStopped, setupRan}
	t.Cleanup(func() {
		elevated, setupStop, setupPerson, setupPlan = saved[0].(func() bool), saved[1].(func() (bool, error)), saved[2].(func(string) (install.Choice, error)), saved[3].(func(config.UserInfo) []baits.Availability)
		setupStart, setupStatus, setupLoadConfig, startSetupGuard = saved[4].(func() error), saved[5].(func() (svcctl.State, error)), saved[6].(func() (*config.Config, error)), saved[7].(func())
		setupStopped, setupRan = saved[8].(bool), saved[9].(bool)
	})
	var started int
	elevated = func() bool { return true }
	startSetupGuard = func() {}
	setupStop = func() (bool, error) { return true, nil }
	setupPerson = func(string) (install.Choice, error) { return install.Choice{User: config.UserInfo{Name: "bob"}}, nil }
	setupPlan = func(config.UserInfo) []baits.Availability { return nil }
	setupStatus = func() (svcctl.State, error) { return svcctl.Stopped, nil }
	setupStart = func() error { started++; return nil }
	setupLoadConfig = func() (*config.Config, error) { return nil, errors.New("unreadable") }
	setupStopped, setupRan = false, false
	if err := runInstall(true, installFlags{yes: true}); err == nil {
		t.Fatal("unreadable settings: no error")
	}
	if started != 1 {
		t.Errorf("setup stopped ABA, then failed: started %d times", started)
	}
}

// Re-check 5: the guard waits until setup's end of its pipe closes, then
// starts the service (installed and stopped), and not before.
func TestSetupGuardStartsABAWhenSetupEnds(t *testing.T) {
	status, start, pause := guardStatus, guardStart, guardPause
	t.Cleanup(func() { guardStatus, guardStart, guardPause = status, start, pause })
	var mu sync.Mutex
	started := 0
	guardStatus = func() (svcctl.State, error) { return svcctl.Stopped, nil }
	guardStart = func() error { mu.Lock(); started++; mu.Unlock(); return nil }
	guardPause = 10 * time.Millisecond
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c := setupGuardCmd()
	c.SetIn(r)
	c.SetArgs(nil)
	done := make(chan error, 1)
	go func() { done <- c.RunE(c, nil) }()
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	early := started
	mu.Unlock()
	if early != 0 {
		t.Fatalf("started while setup was still running")
	}
	w.Close() // (setup ends, however)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the guard didn't end after setup did")
	}
	if started != 1 {
		t.Errorf("setup ended: started %d times", started)
	}
}
