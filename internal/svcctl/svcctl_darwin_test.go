package svcctl

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// `aba doctor` shows the program the daemon runs: the one ABA wrote there.
func TestProgramOfTheDaemon(t *testing.T) {
	exe := "/Library/Application Support/File Access Monitor/File Access Monitor.app/Contents/MacOS/famsvc"
	if got, err := programArg(plistText(exe)); err != nil || got != exe {
		t.Fatalf("%q, %v", got, err)
	}
	if got, _ := programArg(plistText("/tmp/a&b/famsvc")); got != "/tmp/a&b/famsvc" {
		t.Fatalf("escaped: %q", got)
	}
}

// fakeLaunchd stands in for launchctl: the job is loaded while loaded is
// true; answers lists what each bootout/bootstrap/kickstart call returns, in
// order (nil once used up); leaveAfter unloads the job after that many
// polls of `launchctl print` (a bootout launchd finishes on its own).
type fakeLaunchd struct {
	loaded     bool
	state      string
	answers    map[string][]error
	leaveAfter int
	prints     int
	calls      []string
}

func (f *fakeLaunchd) run(args ...string) (string, error) {
	f.calls = append(f.calls, args[0])
	if args[0] == "print" {
		f.prints++
		if f.leaveAfter > 0 && f.prints >= f.leaveAfter {
			f.loaded = false
		}
		if !f.loaded {
			return "", errors.New("Could not find service")
		}
		return "system/x = {\n\tstate = " + f.state + "\n\tpid = 4242\n}", nil
	}
	var err error
	if a := f.answers[args[0]]; len(a) > 0 {
		err, f.answers[args[0]] = a[0], a[1:]
	}
	if err == nil {
		switch args[0] {
		case "bootout":
			f.loaded = false
		case "bootstrap", "kickstart":
			f.loaded, f.state, f.leaveAfter = true, "running", 0
		}
	}
	return "", err
}

func withLaunchd(t *testing.T, f *fakeLaunchd) {
	t.Helper()
	l, p := launchctl, pause
	launchctl, pause = f.run, func(time.Duration) {}
	t.Cleanup(func() { launchctl, pause = l, p })
}

// launchctl gives up waiting for a bootout before launchd does (36:
// Operation now in progress): the job leaves a moment later, and that's a
// stop, not a failed update that leaves the old version running.
func TestStopWaitsOutABootoutLaunchdIsStillDoing(t *testing.T) {
	f := &fakeLaunchd{loaded: true, state: "running", leaveAfter: 6,
		answers: map[string][]error{"bootout": {errors.New("Boot-out failed: 36: Operation now in progress"), errors.New("36"), errors.New("36")}}}
	withLaunchd(t, f)
	if err := bootoutPatiently(120); err != nil {
		t.Fatal(err)
	}
	// One that never leaves is still a failure.
	f = &fakeLaunchd{loaded: true, state: "running",
		answers: map[string][]error{"bootout": make([]error, 0, 100)}}
	for i := 0; i < 100; i++ {
		f.answers["bootout"] = append(f.answers["bootout"], errors.New("Boot-out failed: 36: Operation now in progress"))
	}
	withLaunchd(t, f)
	if err := bootoutPatiently(20); err == nil {
		t.Fatal("a job that never left was taken as stopped")
	}
}

// Right after a bootout, launchd may still be removing the old job: the
// kickstart hits it as it leaves, the bootstrap after gets "5: Input/output
// error". It's tried again until it takes; an update took that moment for
// the new version failing and rolled back.
func TestLoadWaitsOutTheOldJobLeaving(t *testing.T) {
	f := &fakeLaunchd{loaded: true, state: "not running", leaveAfter: 2,
		answers: map[string][]error{
			"kickstart": {errors.New("Could not kickstart service: 113: Could not find specified service")},
			"bootstrap": {errors.New("Bootstrap failed: 5: Input/output error"), errors.New("Bootstrap failed: 37: Operation already in progress")},
		}}
	withLaunchd(t, f)
	if err := loadPatiently(60); err != nil {
		t.Fatal(err)
	}
	if !f.loaded || f.state != "running" {
		t.Fatalf("not loaded and running: %v", f.calls)
	}
	// A plist launchd keeps refusing is still a failure, after a while.
	f = &fakeLaunchd{answers: map[string][]error{"bootstrap": make([]error, 30)}}
	for i := range f.answers["bootstrap"] {
		f.answers["bootstrap"][i] = errors.New("Bootstrap failed: 5: Input/output error")
	}
	withLaunchd(t, f)
	if err := loadPatiently(20); err == nil {
		t.Fatal("a refused bootstrap was taken as started")
	}
}

func TestDisabledIn(t *testing.T) {
	out := "\tdisabled services = {\n\t\t\"com.apple.ftpd\" => disabled\n\t\t\"" + Label + "\" => enabled\n\t}\n"
	if disabledIn(out, Label) {
		t.Fatal("enabled read as disabled")
	}
	if !disabledIn(strings.Replace(out, "=> enabled", "=> disabled", 1), Label) || !disabledIn("\""+Label+"\" => true", Label) {
		t.Fatal("disabled not read")
	}
}

func TestLaunchdNeedsConfirmedState(t *testing.T) {
	withLaunchd(t, &fakeLaunchd{loaded: true, state: "spawn scheduled"})
	if loaded, state, _, err := job(); !loaded || state != "spawn scheduled" || err != nil {
		t.Fatalf("pending job: %v %q %v", loaded, state, err)
	}
	failure := errors.New("query unavailable")
	launchctl = func(...string) (string, error) { return "", failure }
	if err := stop(); !errors.Is(err, failure) {
		t.Fatalf("query failure treated as stopped: %v", err)
	}
	if err := bootoutPatiently(2); !errors.Is(err, failure) {
		t.Fatalf("unconfirmed bootout: %v", err)
	}
	launchctl = func(...string) (string, error) { return "system/x = {}", nil }
	if _, _, _, err := job(); err == nil {
		t.Fatal("missing state accepted")
	}
	launchctl = func(...string) (string, error) { return "system/x = {\n\tstate = running\n}", nil }
	if _, _, _, err := job(); err == nil {
		t.Fatal("missing process ID accepted")
	}
	if err := waitExit(func() error { return nil }, 2); err == nil {
		t.Fatal("live process counted as gone")
	}
	if err := waitExit(func() error { return failure }, 2); !errors.Is(err, failure) {
		t.Fatalf("failed exit probe: %v", err)
	}
	probes := 0
	if err := waitExit(func() error {
		probes++
		if probes == 2 {
			return syscall.ESRCH
		}
		return nil
	}, 2); err != nil || probes != 2 {
		t.Fatalf("exit after %d probes: %v", probes, err)
	}
}

func TestLaunchdWaitsForMatchingReadySignal(t *testing.T) {
	withLaunchd(t, &fakeLaunchd{loaded: true, state: "running"})
	pause = time.Sleep
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "ready")
		for _, pid := range []string{"", "42", "4242"} {
			if pid != "" {
				if err := os.WriteFile(file, []byte(pid), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := waitReady(file, time.Now().Add(time.Second)); (err == nil) != (pid == "4242") {
				t.Errorf("ready signal %q, error %v", pid, err)
			}
		}
	})
}
