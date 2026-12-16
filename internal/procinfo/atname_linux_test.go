package procinfo

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// upgradedLive runs a root-owned program from a root folder (as a package
// installs it), with no on-time start record, and returns its pid and the
// "update" (a new file renamed over it, as apt and dnf do).
func upgradedLive(t *testing.T, p string) (uint32, func()) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, _ := os.ReadFile(sleep)
	rootFile(t, p, b)
	c := exec.Command(p, "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	time.Sleep(100 * time.Millisecond)
	SetExecRecord(nil) // (no on-time look: running before ABA's service started)
	forgetAtNames()
	t.Cleanup(forgetAtNames)
	return uint32(c.Process.Pid), func() {
		if err := os.WriteFile(p+".new", b, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			t.Fatal(err)
		}
	}
}

// Re-check 4: a program already running when ABA's service starts (after an
// ABA update or a restart of the service, everything is), then replaced by
// a routine update while it runs, keeps its name: ABA noted it at its name
// when it started looking.
func TestRunningBeforeABAThenUpgradedLive(t *testing.T) {
	p := "/usr/local/bin/aba-test-before"
	pid, upgrade := upgradedLive(t, p)
	NoteRunningAtName() // ABA's service starts
	upgrade()
	if got, _ := ImagePath(pid); got != p {
		t.Fatalf("named %q after a routine update, want %q", got, p)
	}
	// ABA's service restarted only after the update: the program already
	// runs a deleted file when the new run looks, so nothing is noted and
	// it has no pass (as before this round).
	forgetAtNames()
	NoteRunningAtName()
	if got, _ := ImagePath(pid); got == p {
		t.Fatalf("named %s: already replaced when ABA looked", got)
	}
}

// The same with ABA's service restarted before the update.
func TestRunningAcrossAServiceRestartThenUpgradedLive(t *testing.T) {
	p := "/usr/local/bin/aba-test-restart"
	pid, upgrade := upgradedLive(t, p)
	NoteRunningAtName() // first run
	forgetAtNames()     // the service stops
	NoteRunningAtName() // and starts again
	upgrade()
	if got, _ := ImagePath(pid); got != p {
		t.Fatalf("named %q, want %q", got, p)
	}
}

// Swapped before ABA starts: nothing.
func TestReplacedBeforeABAStartsLive(t *testing.T) {
	p := "/usr/local/bin/aba-test-swapped"
	pid, upgrade := upgradedLive(t, p)
	upgrade()
	NoteRunningAtName()
	NoteAtName(pid) // (a late look the same)
	if got, _ := ImagePath(pid); got == p {
		t.Fatalf("named %s: it was already replaced when ABA looked", got)
	}
}

// Final Linux run, line 10: what was noted before a restart of ABA's
// service (kept in its data folder, netrec's keep.go) is taken back after
// it, so a program replaced by an update while it ran, then an ABA
// restart, keeps its package's name.
func TestKeptAcrossARestartThenUpgradedLive(t *testing.T) {
	p := "/usr/local/bin/aba-test-kept"
	pid, upgrade := upgradedLive(t, p)
	NoteRunningAtName() // first run
	img, dev, ino, ok := NotedAtNameOf(pid)
	if !ok || img != p {
		t.Fatalf("not noted: %q %v", img, ok)
	}
	upgrade()           // a routine update while it runs
	forgetAtNames()     // the service stops
	NoteRunningAtName() // and starts again: it runs a deleted file now
	if got, _ := ImagePath(pid); got == p {
		t.Fatalf("named %s with nothing kept", got)
	}
	if RestoreAtName(pid, img, dev, ino+1) {
		t.Fatal("taken back for another file")
	}
	if RestoreAtName(uint32(os.Getpid()), img, dev, ino) {
		t.Fatal("taken back for another process")
	}
	if !RestoreAtName(pid, img, dev, ino) {
		t.Fatal("not taken back")
	}
	if got, _ := ImagePath(pid); got != p {
		t.Fatalf("named %q after the restart, want %q", got, p)
	}
}

// Kept or not, the deleted-name rule still decides: a file of an ordinary
// user's, deleted while it runs, is named only by its own folder (one
// anybody can write to: no pass), never by a package's.
func TestKeptOwnFileDeletedGetsNoPassLive(t *testing.T) {
	own := ownCopy(t, "tracker-miner-fs-3")
	c := exec.Command(own, "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	time.Sleep(100 * time.Millisecond)
	pid := uint32(c.Process.Pid)
	forgetAtNames()
	t.Cleanup(forgetAtNames)
	NoteRunningAtName()
	img, dev, ino, ok := NotedAtNameOf(pid)
	if !ok {
		t.Fatal("not noted")
	}
	os.Remove(own)
	forgetAtNames()
	RestoreAtName(pid, img, dev, ino)
	got, _ := ImagePath(pid)
	if got != own {
		t.Fatalf("named %q, want its own folder's name %q", got, own)
	}
	if !strings.HasPrefix(got, "/var/tmp/") {
		t.Fatalf("named %q", got)
	}
}

// A root file swapped at a package's name by something that isn't a routine
// update (the running copy replaced before ABA ever saw it there): nothing
// kept names it, so no pass, restart or not.
func TestSwappedBeforeABASawItKeepsNothingLive(t *testing.T) {
	p := "/usr/local/bin/aba-test-swapped-kept"
	pid, upgrade := upgradedLive(t, p)
	upgrade()
	NoteRunningAtName()
	if _, _, _, ok := NotedAtNameOf(pid); ok {
		t.Fatal("noted a file that was already replaced")
	}
	var st unix.Stat_t
	unix.Stat(p, &st) // (the new file at the name: not the one running)
	if RestoreAtName(pid, p, st.Dev, st.Ino) {
		t.Fatal("taken back for the file at the name, not the running one")
	}
	if got, _ := ImagePath(pid); got == p {
		t.Fatalf("named %s", got)
	}
}

// From the re-check of the final Linux fixes: a process that execs into
// another file keeps its PID and start time, and must not get back the word
// kept for the file it ran before (the running file is what was kept, not
// the process).
func TestKeptWordNotForAnExecIntoAnotherFileLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	sb, _ := os.ReadFile(shell)
	if real, err := os.Readlink(shell); err == nil && real != "" { // (sh is often a link to dash or bash)
		if !strings.HasPrefix(real, "/") {
			real = shell[:strings.LastIndex(shell, "/")+1] + real
		}
		sb, _ = os.ReadFile(real)
	}
	slb, _ := os.ReadFile(sleep)
	first, then := "/usr/local/bin/aba-test-exec-first", "/usr/local/bin/aba-test-exec-then"
	rootFile(t, first, sb)
	rootFile(t, then, slb)
	c := exec.Command(first, "-c", "read x; exec "+then+" 30")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	pid := uint32(c.Process.Pid)
	time.Sleep(100 * time.Millisecond)
	SetExecRecord(nil)
	forgetAtNames()
	t.Cleanup(forgetAtNames)
	NoteRunningAtName()
	img, dev, ino, ok := NotedAtNameOf(pid)
	if !ok || img != first {
		t.Fatalf("not noted at its first file: %q %v", img, ok)
	}
	start, err := CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	in.Write([]byte("go\n")) // it execs into the other file now
	deadline := time.Now().Add(3 * time.Second)
	for {
		if p, _ := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe"); p == then {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("it didn't exec")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if now, err := CreateTime(pid); err != nil || now != start {
		t.Fatalf("the start changed across the exec (%v, %v): the test's premise", now, err)
	}
	forgetAtNames() // the service restarts
	if RestoreAtName(pid, img, dev, ino) {
		t.Fatal("the word kept for its first file was taken back after an exec into another")
	}
	if got, _ := ImagePath(pid); got == first {
		t.Fatalf("named %s after an exec into %s", got, then)
	}
}
