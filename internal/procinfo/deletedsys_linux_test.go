package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nobody owns the files these tests make "of its own": an ordinary user's.
const nobody = 65534

// ownCopy writes a copy of sleep to a new folder under /var/tmp, owned by an
// ordinary user (root only: the tests below need root to make a view of
// their own anyway).
func ownCopy(t *testing.T, name string) string {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, err := os.ReadFile(sleep)
	if err != nil {
		t.Skip(err)
	}
	dir, err := os.MkdirTemp("/var/tmp", "aba-own-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chown(p, nobody, nobody)
	return p
}

// rootFile writes b to p (a root folder's name) for the test's length.
func rootFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Remove(p) })
}

// holder keeps target open as fd 3 in a view of its own where own is
// mounted at target; skips where this system doesn't let the test make one.
func holder(t *testing.T, own, target string) int {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare")
	}
	h := exec.Command(unshare, "-m", "--propagation", "private", "sh", "-c",
		`mount --bind "$1" "$2" && exec 3<"$2" && exec sleep 30`, "sh", own, target)
	if err := h.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { h.Process.Kill(); h.Wait() })
	fd3 := "/proc/" + itoa(uint32(h.Process.Pid)) + "/fd/3"
	deadline := time.Now().Add(3 * time.Second)
	for {
		if l, _ := os.Readlink(fd3); l == target {
			return h.Process.Pid
		}
		if time.Now().After(deadline) {
			t.Skip("this system doesn't let the test make a private view")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Live (root, privileged container): a program run, from ABA's own view, from
// a file of its own opened through a view of its own where it sits at a
// package program's name, then deleted, is not named by that name.
func TestDeletedRunThroughAnotherViewLive(t *testing.T) {
	own := ownCopy(t, "evil")
	target := "/usr/local/bin/aba-test-target"
	b, _ := os.ReadFile(own)
	rootFile(t, target, b)
	h := holder(t, own, target)
	r := exec.Command("/proc/"+itoa(uint32(h))+"/fd/3", "30")
	if err := r.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { r.Process.Kill(); r.Wait() }()
	time.Sleep(100 * time.Millisecond)
	os.Remove(own)
	pid := uint32(r.Process.Pid)
	if !sameView(pid) {
		t.Skip("not run in ABA's own view")
	}
	got, err := ImagePath(pid)
	if err != nil {
		t.Fatal(err)
	}
	if got == target {
		t.Fatalf("named %s: a deleted file of its own, opened through a view of its own, passed as the program at that name", got)
	}
}

// Live (root, privileged container): the same for a library.
func TestDeletedLibraryLoadedThroughAnotherViewLive(t *testing.T) {
	own := ownCopy(t, "evil.so")
	target := "/usr/lib/libaba-test-b2.so.1.0"
	rootFile(t, target, []byte("real"))
	h := holder(t, own, target)
	cmd := startMapperShowing(t, "/proc/"+itoa(uint32(h))+"/fd/3", target, nil)
	os.Remove(own)
	if f, found := ForeignCode(uint32(cmd.Process.Pid)); !found {
		t.Fatal("a deleted library of its own, loaded through a view of its own, passed as the root folder's")
	} else if !strings.Contains(f, target) {
		t.Errorf("foreign as %q", f)
	}
}

// Live: a program deleted while it runs, with a link to a package's program
// left at its name (or a folder on the way turned into a link), is not named
// through the link; a file whose real name ends in " (deleted)" is named by
// that name.
func TestDeletedWithALinkAtItsNameLive(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, _ := os.ReadFile(sleep)
	run := func(p string) *exec.Cmd {
		c := exec.Command(p, "30")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		time.Sleep(100 * time.Millisecond)
		return c
	}
	base, err := os.MkdirTemp("/var/tmp", "aba-link-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(base)

	dir := filepath.Join(base, "a")
	os.Mkdir(dir, 0o755)
	p := filepath.Join(dir, "prog")
	os.WriteFile(p, b, 0o755)
	c := run(p)
	os.Remove(p)
	os.Symlink(sleep, p)
	if got, _ := ImagePath(uint32(c.Process.Pid)); got == p {
		t.Errorf("named %s through a link left at its name", got)
	}

	dir = filepath.Join(base, "b")
	os.Mkdir(dir, 0o755)
	p = filepath.Join(dir, "prog")
	os.WriteFile(p, b, 0o755)
	c = run(p)
	os.Remove(p)
	os.Rename(dir, dir+".old")
	os.Symlink(filepath.Dir(sleep), dir)
	if got, _ := ImagePath(uint32(c.Process.Pid)); got == p {
		t.Errorf("named %s through a folder turned into a link", got)
	}

	dir = filepath.Join(base, "c")
	os.Mkdir(dir, 0o755)
	p = filepath.Join(dir, "prog (deleted)")
	os.WriteFile(p, b, 0o755)
	os.Symlink(sleep, filepath.Join(dir, "prog"))
	c = run(p)
	if got, _ := ImagePath(uint32(c.Process.Pid)); got != p {
		t.Errorf("a file really named %q: named %q", p, got)
	}
}

// Live (root): honest, a program in a root folder upgraded by its package
// while it runs keeps its name in ABA's own view.
func TestUpgradedProgramInARootFolderLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, _ := os.ReadFile(sleep)
	p := "/usr/local/bin/aba-test-upgraded"
	rootFile(t, p, b)
	c := exec.Command(p, "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	pid := uint32(c.Process.Pid)
	recordStart(t, pid) // (as ABA's record of starts does)
	time.Sleep(100 * time.Millisecond)
	os.Remove(p)
	os.WriteFile(p, b, 0o755)
	if got, err := ImagePath(pid); err != nil || got != p {
		t.Fatalf("%q %v, want %q", got, err, p)
	}
	// With no record of its start, nothing says it was ever at that name.
	SetExecRecord(nil)
	if got, _ := ImagePath(pid); got == p {
		t.Fatalf("named %s with no record of its start", got)
	}
}

// recordStart stands in for ABA's record of process starts: what pid ran
// the moment it started (LookExec), for the test's length.
func recordStart(t *testing.T, pid uint32) {
	t.Helper()
	ct, err := CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	e := LookExec(pid, false)
	SetExecRecord(func(p uint32, c int64) (Exec, bool) { return e, p == pid && c == ct })
	t.Cleanup(func() { SetExecRecord(nil) })
}

// Live (root, privileged container; re-check 3's N2): a root-owned program
// held through a view of its own where it sits at another package's name
// (/usr/bin/yes), deleted by an update, then run from ABA's own view: it was
// never at that name, so it isn't named by it, with or without a record.
func TestRootProgramHeldUnderAnotherNameUntilUpdatedLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	target, err := exec.LookPath("yes")
	if err != nil {
		t.Skip("no yes")
	}
	if target, err = filepath.EvalSymlinks(target); err != nil {
		t.Skip(err)
	}
	sleep, _ := exec.LookPath("sleep")
	b, err := os.ReadFile(sleep)
	if err != nil {
		t.Skip(err)
	}
	interp := "/usr/local/bin/aba-test-interp" // root's, packaged-like
	rootFile(t, interp, b)
	h := holder(t, interp, target)
	// The "update": a new file renamed over the old one.
	if err := os.WriteFile(interp+".new", b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(interp+".new", interp); err != nil {
		t.Fatal(err)
	}
	r := exec.Command("/proc/"+itoa(uint32(h))+"/fd/3", "30")
	if err := r.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { r.Process.Kill(); r.Wait() }()
	pid := uint32(r.Process.Pid)
	if !sameView(pid) {
		t.Skip("not run in ABA's own view")
	}
	// Re-check 4: nor when ABA notes running programs at their name (its
	// service starting, or a late look).
	NoteRunningAtName()
	NoteAtName(pid)
	t.Cleanup(forgetAtNames)
	for _, rec := range []bool{true, false} {
		if rec {
			recordStart(t, pid)
		} else {
			SetExecRecord(nil)
		}
		got, err := ImagePath(pid)
		if err != nil {
			t.Fatal(err)
		}
		if got == target {
			t.Errorf("record %v: named %s, a name it never had", rec, got)
		}
	}
}

// mapFilesReadable skips where this test can't look at the files a process
// has loaded the way ABA does (map_files: ABA's service has every capability;
// a container may not).
func mapFilesReadable(t *testing.T) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/map_files")
	if err != nil || len(ents) == 0 {
		t.Skip("can't read map_files here")
	}
	if _, err := os.Stat("/proc/self/map_files/" + ents[0].Name()); err != nil {
		t.Skip("can't read map_files here")
	}
}
