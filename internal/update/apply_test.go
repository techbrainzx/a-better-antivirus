package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// fakeInstall points Apply at a program folder and an updates folder of the
// test's own, with a fake service whose starts fail failStarts times. It
// returns the updates folder and a log of what happened, in order.
func fakeInstall(t *testing.T, failStarts int) (updates string, log *[]string) {
	t.Helper()
	oldLabel := labelProgram
	labelProgram = func() (string, error) { return "", nil }
	old := []any{dirOf, cliTarget, serviceTarget, serviceStop, serviceStart, placesTarget}
	t.Cleanup(func() {
		labelProgram = oldLabel
		dirOf, cliTarget, serviceTarget = old[0].(func() string), old[1].(func() string), old[2].(func() string)
		serviceStop, serviceStart = old[3].(func() error), old[4].(func() error)
		placesTarget = old[5].(func() string)
	})
	prog := t.TempDir()
	updates = t.TempDir()
	var l []string
	log = &l
	dirOf = func() string { return updates }
	cliTarget = func() string { return filepath.Join(prog, "aba.exe") }
	serviceTarget = func() string { return filepath.Join(prog, "famsvc.exe") }
	placesTarget = func() string { return filepath.Join(prog, "bait-places.txt") }
	serviceStop = func() error { l = append(l, "stop"); return nil }
	serviceStart = func() error {
		l = append(l, "start service "+read(t, serviceTarget()))
		if failStarts > 0 {
			failStarts--
			return errors.New("didn't start")
		}
		return nil
	}
	os.WriteFile(cliTarget(), []byte("old program"), 0o755)
	os.WriteFile(serviceTarget(), []byte("old program"), 0o755)
	return updates, log
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "(none)"
	}
	return string(b)
}

// stage puts a verified download (and its app) in the updates folder.
func stage(t *testing.T, updates string) string {
	src := filepath.Join(updates, "aba-v9.9.9.exe")
	os.WriteFile(src, []byte("new program"), 0o755)
	os.WriteFile(AppBeside(src), []byte("new app"), 0o755)
	return src
}

func TestApplyInstallsTheAppAfterTheProgram(t *testing.T) {
	target, _ := fakeApp(t, true)
	updates, log := fakeInstall(t, 0)
	os.WriteFile(target, []byte("old app"), 0o755)
	inner := appInstall
	appInstall = func(src string) error {
		*log = append(*log, "install app (service binary: "+read(t, serviceTarget())+")")
		return inner(src)
	}
	if err := Apply(stage(t, updates), nil); err != nil {
		t.Fatal(err)
	}
	want := "stop | install app (service binary: new program) | start service new program"
	if got := strings.Join(*log, " | "); got != want {
		t.Errorf("order:\n got %s\nwant %s", got, want)
	}
	if read(t, target) != "new app" || read(t, cliTarget()) != "new program" {
		t.Errorf("after the update: app %q, aba.exe %q", read(t, target), read(t, cliTarget()))
	}
}

func TestApplyPutsTheAppBackWhenTheServiceFails(t *testing.T) {
	target, _ := fakeApp(t, true)
	updates, log := fakeInstall(t, 1)
	os.WriteFile(target, []byte("old app"), 0o755)
	if err := Apply(stage(t, updates), nil); err == nil {
		t.Fatal("a service that didn't start: no error")
	} else if !errors.Is(err, ErrRestored) {
		t.Fatalf("missing rollback result: %v", err)
	}
	if got := strings.Join(*log, " | "); got != "stop | start service new program | start service old program" {
		t.Errorf("order: %s", got)
	}
	if read(t, target) != "old app" || read(t, serviceTarget()) != "old program" {
		t.Errorf("after the rollback: app %q, service %q", read(t, target), read(t, serviceTarget()))
	}
}

func TestApplyRollbackTakesAwayAnAppItAdded(t *testing.T) {
	target, _ := fakeApp(t, true)
	updates, _ := fakeInstall(t, 1)
	if err := Apply(stage(t, updates), nil); err == nil {
		t.Fatal("a service that didn't start: no error")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the app the failed update added is still there: %v", err)
	}
	if left, _ := filepath.Glob(target + ".old-*"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestApplyWithoutAnAppLeavesItAlone(t *testing.T) {
	target, installs := fakeApp(t, true)
	updates, _ := fakeInstall(t, 1)
	os.WriteFile(target, []byte("old app"), 0o755)
	src := filepath.Join(updates, "aba-v9.9.9.exe")
	os.WriteFile(src, []byte("new program"), 0o755) // a version from before the app
	Apply(src, nil)
	if *installs != 0 || read(t, target) != "old app" {
		t.Errorf("installs %d, app %q", *installs, read(t, target))
	}
}

// The bait places that came with the download are installed with the
// program; without them, the ones there stay (the new service fetches its
// own if they aren't its version's).
func TestApplyInstallsTheBaitPlaces(t *testing.T) {
	fakeApp(t, false)
	updates, _ := fakeInstall(t, 0)
	os.WriteFile(placesTarget(), []byte("old places"), 0o644)
	src := stage(t, updates)
	if err := Apply(src, nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, placesTarget()); got != "old places" {
		t.Errorf("without places beside the download: %q", got)
	}
	src = stage(t, updates)
	os.WriteFile(PlacesBeside(src), []byte("new places"), 0o644)
	if err := Apply(src, nil); err != nil {
		t.Fatal(err)
	}
	if got := read(t, placesTarget()); got != "new places" {
		t.Errorf("with places beside the download: %q", got)
	}
}

func TestApplyRollbackRestoresDistinctProgramsAndLists(t *testing.T) {
	fakeApp(t, false)
	updates, _ := fakeInstall(t, 1)
	src := stage(t, updates)
	for p, body := range map[string]string{
		cliTarget(): "old CLI", placesTarget(): "old places",
		PlacesBeside(src): "new places",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := serviceStart
	serviceStart = func() error {
		if read(t, serviceTarget()) == "new program" && (read(t, placesTarget()) != "new places") {
			t.Fatal("new service did not get both new lists")
		}
		return start()
	}
	if err := Apply(src, nil); err == nil {
		t.Fatal("failed startup went unreported")
	}
	for p, want := range map[string]string{cliTarget(): "old CLI", serviceTarget(): "old program", placesTarget(): "old places"} {
		if got := read(t, p); got != want {
			t.Errorf("%s after rollback: %q, want %q", p, got, want)
		}
	}
}

func TestApplyDoesNotUseStaleServiceBackup(t *testing.T) {
	fakeApp(t, true)
	updates, log := fakeInstall(t, 1)
	if err := os.Remove(serviceTarget()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updates, "rollback.exe"), []byte("stale"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Apply(stage(t, updates), nil); err == nil || len(*log) != 0 || read(t, cliTarget()) != "old program" {
		t.Fatalf("changed installation without a current backup: %v, %v", err, *log)
	}
}

func TestApplyReportsIncompleteRollbackAndAttemptsAllRepairs(t *testing.T) {
	app, _ := fakeApp(t, true)
	updates, log := fakeInstall(t, 2)
	if err := os.WriteFile(app, []byte("old app"), 0o755); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("app restore failed")
	appRestore = func(string) error { return failed }
	err := Apply(stage(t, updates), nil)
	if errors.Is(err, ErrRestored) || !errors.Is(err, failed) || !strings.Contains(err.Error(), "restart the previous service") || strings.Contains(err.Error(), "version restored") {
		t.Fatalf("inaccurate rollback result: %v", err)
	}
	if read(t, cliTarget()) != "old program" || strings.Join(*log, " | ") != "stop | start service new program | start service old program" {
		t.Fatalf("stopped recovering after an error: %v", *log)
	}
}

func TestApplyHonorsAppOptOutAfterStaging(t *testing.T) {
	_, installs := fakeApp(t, false)
	updates, _ := fakeInstall(t, 0)
	if err := Apply(stage(t, updates), nil); err != nil || *installs != 0 {
		t.Fatalf("app installs %d, err %v", *installs, err)
	}
}

func TestApplySharedServiceAndCLI(t *testing.T) {
	fakeApp(t, false)
	updates, log := fakeInstall(t, 1)
	cliTarget = serviceTarget
	if err := Apply(stage(t, updates), nil); err == nil {
		t.Fatal("failed startup went unreported")
	}
	if got := strings.Join(*log, " | "); got != "stop | start service new program | start service old program" {
		t.Fatalf("unexpected restart: %s", got)
	}
	if _, err := os.Stat(filepath.Join(updates, "rollback-cli.exe")); !os.IsNotExist(err) {
		t.Fatal("backed up the same executable twice")
	}
}

func TestApplyCopyFailureReportsFailedRestart(t *testing.T) {
	fakeApp(t, false)
	updates, log := fakeInstall(t, 1)
	src := stage(t, updates)
	serviceStop = func() error { return os.Remove(src) }
	err := Apply(src, nil)
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "restart the previous service") {
		t.Fatalf("expected both copy and restart errors: %v", err)
	}
	if len(*log) != 1 || (*log)[0] != "start service old program" || read(t, cliTarget()) != "old program" {
		t.Fatalf("expected original program and a restart attempt: %v", *log)
	}
}

// A new version that is still starting at the end of the wait (a slow PC) is
// kept: the update doesn't roll back and stop it half way.
func TestApplyKeepsANewVersionThatIsStillStarting(t *testing.T) {
	target, _ := fakeApp(t, true)
	updates, log := fakeInstall(t, 0)
	os.WriteFile(target, []byte("old app"), 0o755)
	start := serviceStart
	serviceStart = func() error { start(); return fmt.Errorf("waited: %w", svcctl.ErrStillStarting) }
	if err := Apply(stage(t, updates), nil); err != nil {
		t.Fatalf("still starting taken for a failure: %v", err)
	}
	if got := strings.Join(*log, " | "); got != "stop | start service new program" {
		t.Errorf("order: %s", got)
	}
	if read(t, serviceTarget()) != "new program" || read(t, target) != "new app" {
		t.Errorf("after the update: service %q, app %q", read(t, serviceTarget()), read(t, target))
	}
}
