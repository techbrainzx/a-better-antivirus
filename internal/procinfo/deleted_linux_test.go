package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A program or library whose file was deleted while it runs keeps its name
// only when the running file earns it (see keepDeletedName).
func TestDeletedKeepsItsNameOnlyWhenTheRunningFileEarnsIt(t *testing.T) {
	for _, c := range []struct {
		what                                    string
		same, anyView, system, rootDir, atStart bool
		want                                    bool
	}{
		{"a program upgraded by its package, ABA's own view", true, false, true, true, true, true},
		{"a library upgraded under a service with a private view of the disk", false, true, true, true, false, true},
		{"a program upgraded under a service with a private view of the disk", false, false, true, true, true, false},
		{"a file of its own under a root folder's name, ABA's own view", true, false, false, true, true, false},
		{"a library of its own under a root folder's name, any view", false, true, false, true, false, false},
		{"a program of your own, deleted from your own folder", true, false, false, false, false, true},
		{"a program of your own, in a view of its own", false, false, false, false, false, false},
		{"root's own file left in a folder anyone can write to", true, false, true, false, false, true},
		// N2: root's file, but never at that name when it started (held
		// through a view of its own), or no record says so.
		{"root's program held under another program's name until updated", true, false, true, true, false, false},
	} {
		if got := keepDeletedIn(c.same, c.anyView, c.system, c.rootDir, c.atStart); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

// Live: a program run from a file that is then replaced (as a package
// upgrade does) or removed is still named by its path in ABA's own view.
func TestDeletedWhileRunningLive(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, err := os.ReadFile(sleep)
	if err != nil {
		t.Skip(err)
	}
	for _, replace := range []bool{true, false} {
		dir := t.TempDir()
		prog := filepath.Join(dir, "prog")
		if err := os.WriteFile(prog, b, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(prog, "30")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer cmd.Process.Kill()
		time.Sleep(100 * time.Millisecond)
		os.Remove(prog)
		if replace {
			os.WriteFile(prog, b, 0o755)
		}
		got, err := ImagePath(uint32(cmd.Process.Pid))
		if err != nil || got != prog {
			t.Errorf("replace=%v: %q %v, want %q", replace, got, err, prog)
		}
		if strings.HasPrefix(got, "/proc/") {
			t.Errorf("replace=%v: named as a sandbox's file", replace)
		}
		cmd.Process.Kill()
		cmd.Wait()
	}
}

// Live, where this system lets the test make a private view (root, or a
// container allowed to): a file of its own mounted over another name in a
// private view, run, then deleted, is no longer named by that other name.
func TestDeletedInAPrivateViewLive(t *testing.T) {
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, _ := os.ReadFile(sleep)
	dir := t.TempDir()
	own, target := filepath.Join(dir, "own"), filepath.Join(dir, "target")
	if os.WriteFile(own, b, 0o755) != nil || os.WriteFile(target, b, 0o755) != nil {
		t.Fatal("couldn't write the files")
	}
	cmd := exec.Command(unshare, "-m", "--propagation", "private", "sh", "-c", `mount --bind "$1" "$2" && exec "$2" 30`, "sh", own, target)
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := uint32(cmd.Process.Pid)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if l, _ := os.Readlink("/proc/" + itoa(pid) + "/exe"); l == target {
			break
		}
		if time.Now().After(deadline) {
			t.Skip("this system doesn't let the test make a private view")
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Remove(own)
	got, err := ImagePath(pid)
	if err != nil {
		t.Fatal(err)
	}
	if got == target {
		t.Fatalf("named %s: a file of its own in a private view passed as the file at that name", got)
	}
	if !strings.HasPrefix(got, "/proc/") {
		t.Errorf("named %s, want its own view's name", got)
	}
}

func itoa(n uint32) string { return strconv.Itoa(int(n)) }

// Live, where this system lets the test make a private view: a copy of a
// program mounted over another name, run there, which then moves its root
// folder so that its own mount table no longer shows that mount, and whose
// file is then deleted. It is not named by the other name.
func TestDeletedInAPrivateViewThatHidesItsMountLive(t *testing.T) {
	unshare, err := exec.LookPath("unshare")
	if err != nil || os.Getuid() != 0 {
		t.Skip("needs root and unshare (container only)")
	}
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Skip(err)
	}
	dir, err := os.MkdirTemp("/var/tmp", "aba-deleted-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	own, target, top := filepath.Join(dir, "own"), filepath.Join(dir, "target"), filepath.Join(dir, "top")
	if os.WriteFile(own, b, 0o755) != nil || os.WriteFile(target, []byte("#!/bin/sh\n"), 0o755) != nil || os.Mkdir(top, 0o755) != nil {
		t.Fatal("couldn't write the files")
	}
	cmd := exec.Command(unshare, "-m", "--propagation", "private", "sh", "-c",
		`mount --rbind / "$3" && mount --bind "$1" "$2" && exec "$2" -test.run '^TestMovesItsRootHelper$'`, "sh", own, target, top)
	cmd.Env = append(os.Environ(), "ABA_TEST_NEW_ROOT="+top)
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := itoa(uint32(cmd.Process.Pid))
	deadline := time.Now().Add(5 * time.Second)
	for {
		exe, _ := os.Readlink("/proc/" + pid + "/exe")
		root, _ := os.Readlink("/proc/" + pid + "/root")
		if exe == target && root != "/" && root != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Skip("this system doesn't let the test make a private view")
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Remove(own)
	got, err := ImagePath(uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	if got == target {
		t.Fatalf("named %s: a deleted file of its own, run in a private view that hides its mount, passed as the file at that name", got)
	}
	if !strings.HasPrefix(got, "/proc/") {
		t.Errorf("named %s, want its own view's name", got)
	}
}

// TestMovesItsRootHelper is the program TestDeletedInAPrivateViewThatHidesItsMountLive
// runs: it moves its root folder, then waits.
func TestMovesItsRootHelper(t *testing.T) {
	top := os.Getenv("ABA_TEST_NEW_ROOT")
	if top == "" {
		return
	}
	if err := syscall.Chroot(top); err != nil {
		os.Exit(3)
	}
	os.Chdir("/")
	time.Sleep(30 * time.Second)
	os.Exit(0)
}
