package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// newInstallDir makes a folder like the program folder (its name has spaces)
// with a few files in it.
func newInstallDir(t *testing.T, names ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "File Access Monitor")
	if err := os.MkdirAll(filepath.Join(dir, "updates"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// running is a program started by runCopy; done closes when it has exited.
type running struct {
	cmd  *exec.Cmd
	done chan struct{}
}

// runCopy runs a copy of Windows' ping.exe from dir as name (a program
// running from the folder, like aba.exe), for a minute at most.
func runCopy(t *testing.T, dir, name string) running {
	t.Helper()
	sys, _ := windows.GetSystemDirectory()
	b, err := os.ReadFile(filepath.Join(sys, "PING.EXE"))
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, name)
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-n", "60", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := running{cmd, make(chan struct{})}
	go func() { cmd.Wait(); close(r.done) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-r.done })
	return r
}

func exited(r running, within time.Duration) bool {
	select {
	case <-r.done:
		return true
	case <-time.After(within):
		return false
	}
}

func waitGone(p string, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

// Test run 3, B16: an aba.exe started before `aba update apply` renamed its
// file (aba.exe.old-<n>) was still running after the uninstall and kept the
// folder. Uninstalling ends every program running from the folder, whatever
// its file is called now, and nothing running from anywhere else.
func TestStopProgramsInEndsRenamedCopies(t *testing.T) {
	dir := newInstallDir(t)
	old := runCopy(t, dir, "aba.exe")
	if err := os.Rename(filepath.Join(dir, "aba.exe"), filepath.Join(dir, "aba.exe.old-1796667652525089800")); err != nil {
		t.Fatal(err)
	}
	app := runCopy(t, dir, "aba-app.exe")
	elsewhere := runCopy(t, t.TempDir(), "aba.exe")

	if n := stopProgramsIn(dir); n != 2 {
		t.Errorf("ended %d, want 2", n)
	}
	if !exited(old, 5*time.Second) || !exited(app, 5*time.Second) {
		t.Fatal("a program from the folder is still running")
	}
	if exited(elsewhere, time.Second) {
		t.Fatal("a program from another folder was ended")
	}
}

func TestAncestorsAreThisProcesssStarters(t *testing.T) {
	snap, err := procinfo.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	up := ancestors(snap, uint32(os.Getpid()))
	if len(up) == 0 || up[0] != uint32(os.Getppid()) {
		t.Fatalf("ancestors %v, parent %d", up, os.Getppid())
	}
}

// What can be deleted is, at once; a program still running is renamed to a
// name of its own and left to the helper; folders go when they're empty.
func TestClearDirLeavesOnlyRenamedFilesInUse(t *testing.T) {
	dir := newInstallDir(t, "bait-places.txt", `updates\aba.exe.zip`)
	runCopy(t, dir, "aba.exe")
	before := time.Now()
	left, dirs, stuck := clearDir(dir, before)
	if len(stuck) != 0 {
		t.Fatalf("stuck: %v", stuck)
	}
	if len(left) != 1 || filepath.Dir(left[0]) != dir || left[0] == filepath.Join(dir, "aba.exe") || !exists(left[0]) {
		t.Fatalf("left %v", left)
	}
	if exists(filepath.Join(dir, "aba.exe")) || exists(filepath.Join(dir, "bait-places.txt")) || exists(filepath.Join(dir, "updates")) {
		t.Fatal("something that could be deleted is still there")
	}
	if len(dirs) != 1 || dirs[0] != dir {
		t.Fatalf("folders left %v", dirs)
	}
}

// The helper deletes the leftovers once they're free, and the folder.
func TestFinishAfterExitWaitsForTheFilesToBeFree(t *testing.T) {
	dir := newInstallDir(t, "aba.exe.old-1")
	// Like a program that is still running: its file can't be deleted yet.
	busy, err := os.Open(filepath.Join(dir, "aba.exe.old-1"))
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, "updates"))
	if err := finishAfterExit(dir, []string{filepath.Join(dir, "aba.exe.old-1")}, []string{dir}); err != nil {
		busy.Close()
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if !exists(filepath.Join(dir, "aba.exe.old-1")) {
		busy.Close()
		t.Fatal("the file in use should still be there")
	}
	busy.Close()
	if !waitGone(dir, 20*time.Second) {
		t.Fatalf("%s is still there 20 s after it became free", dir)
	}
}

// B16 itself: a new install going in while the helper waits keeps its files.
func TestFinishAfterExitNeverDeletesANewInstall(t *testing.T) {
	dir := newInstallDir(t, "aba.exe.old-1")
	leftover := filepath.Join(dir, "aba.exe.old-1")
	busy, err := os.Open(leftover)
	if err != nil {
		t.Fatal(err)
	}
	if err := finishAfterExit(dir, []string{leftover}, []string{filepath.Join(dir, "updates"), dir}); err != nil {
		busy.Close()
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	// New files, under names an install uses (not aba.exe: see the next test).
	os.MkdirAll(filepath.Join(dir, "updates"), 0o755) // (the helper took the empty one)
	for _, name := range []string{"famsvc.exe", "bait-places.txt", `updates\x.zip`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("new"), 0o644); err != nil {
			busy.Close()
			t.Fatal(err)
		}
	}
	busy.Close()
	if !waitGone(leftover, 20*time.Second) {
		t.Fatal("the leftover wasn't deleted once free")
	}
	time.Sleep(3 * time.Second)
	for _, name := range []string{"famsvc.exe", "bait-places.txt", `updates\x.zip`} {
		if !exists(filepath.Join(dir, name)) {
			t.Errorf("the new install's %s was deleted", name)
		}
	}
}

// Once a new aba.exe is there the helper stops: what's left is the new
// install's to tidy (copyInto deletes aba.exe.old-*).
func TestFinishAfterExitStopsForANewInstall(t *testing.T) {
	dir := newInstallDir(t, "aba.exe.old-1")
	leftover := filepath.Join(dir, "aba.exe.old-1")
	busy, err := os.Open(leftover)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := finishAfterExit(dir, []string{leftover}, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "aba.exe"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	busy.Close()
	time.Sleep(4 * time.Second)
	if !exists(leftover) || !exists(filepath.Join(dir, "aba.exe")) {
		t.Fatal("the helper went on after a new aba.exe appeared")
	}
	if n := stopPendingDeletes(dir); n != 0 {
		t.Fatalf("%d helper(s) still running", n)
	}
}

// `aba install` stops a helper still deleting the folder: this version's,
// and ABA 0.12's `rmdir /s /q` loop, which deleted a new install's files.
// A helper for another folder is none of its business.
func TestStopPendingDeletes(t *testing.T) {
	dir := newInstallDir(t, "aba.exe.old-1")
	other := newInstallDir(t, "aba.exe.old-1")
	busy, err := os.Open(filepath.Join(dir, "aba.exe.old-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	busyOther, err := os.Open(filepath.Join(other, "aba.exe.old-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer busyOther.Close()
	if err := finishAfterExit(dir, []string{filepath.Join(dir, "aba.exe.old-1")}, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := finishAfterExit(other, []string{filepath.Join(other, "aba.exe.old-1")}, []string{filepath.Join(other, "updates"), other}); err != nil {
		t.Fatal(err)
	}
	// ABA 0.12's helper, as it was.
	sys, _ := windows.GetSystemDirectory()
	legacy := exec.Command(filepath.Join(sys, "cmd.exe"))
	legacy.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true,
		CmdLine: `cmd.exe /d /c "for /l %i in (1,1,900) do @(ping -n 2 127.0.0.1 >nul & rmdir /s /q "` + dir +
			`" 2>nul & if not exist "` + dir + `" exit)"`,
	}
	if err := legacy.Start(); err != nil {
		t.Fatal(err)
	}
	old := running{legacy, make(chan struct{})}
	go func() { legacy.Wait(); close(old.done) }()
	t.Cleanup(func() { legacy.Process.Kill(); <-old.done })
	time.Sleep(time.Second)

	if n := stopPendingDeletes(dir); n != 2 {
		t.Fatalf("stopped %d, want 2", n)
	}
	if !exited(old, 5*time.Second) {
		t.Fatal("the old helper is still running")
	}
	os.WriteFile(filepath.Join(dir, "famsvc.exe"), []byte("new"), 0o644)
	busy.Close()
	time.Sleep(4 * time.Second)
	if !exists(filepath.Join(dir, "aba.exe.old-1")) || !exists(filepath.Join(dir, "famsvc.exe")) {
		t.Fatal("a stopped helper deleted something")
	}
	// The other folder's helper is still at work.
	busyOther.Close()
	if !waitGone(other, 20*time.Second) {
		t.Fatal("the other folder's helper was stopped")
	}
}
