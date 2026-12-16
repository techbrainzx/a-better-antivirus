//go:build darwin || linux

package session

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

// A popup the service keeps can be closed, with everything it started (on
// macOS the chain is launchctl, sudo, aba notify and osascript's dialog): a
// popup nobody answers mustn't stay once it isn't wanted.
func TestPopupEndsItsGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child")
	cmd := exec.Command("/bin/sh", "-c", `sleep 60 & echo $! > "$0"; wait`, pidFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := watchPopup(1, cmd)
	if !p.Running() || p.Session() != 1 {
		t.Fatal("the waiting popup isn't running")
	}
	child := 0
	for i := 0; child == 0 && i < 50; i++ { // sh starts its sleep
		b, _ := os.ReadFile(pidFile)
		child, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		time.Sleep(20 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("the popup's child never started")
	}
	p.End()
	if p.Running() {
		t.Fatal("still running after End")
	}
	// What it started (sleep) is gone too.
	for i := 0; !gone(child); i++ {
		if i > 50 {
			t.Fatal("the popup's child is still running after End")
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.End() // twice is harmless
	var nilPopup *Popup
	nilPopup.End()
	if nilPopup.Running() {
		t.Fatal("a nil popup runs")
	}
}

// One that the person answered (it exited) isn't running, and End leaves
// its (reusable) process group number alone.
func TestPopupAnswered(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := watchPopup(1, cmd)
	for i := 0; p.Running(); i++ {
		if i > 50 {
			t.Fatal("an exited popup still runs")
		}
		time.Sleep(50 * time.Millisecond)
	}
	called := false
	p.end = func() { called = true }
	p.End()
	if called {
		t.Fatal("End signalled a popup that had exited")
	}
}

// gone: pid has ended (a zombie nobody reaped counts: a container's init may
// not reap orphans).
func gone(pid int) bool {
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		if i := strings.LastIndexByte(string(b), ')'); i > 0 && i+2 < len(b) {
			return b[i+2] == 'Z' || b[i+2] == 'X'
		}
		return false
	} else if _, serr := os.Stat("/proc/self/stat"); serr == nil {
		return true // /proc works and pid isn't there
	}
	return syscall.Kill(pid, 0) != nil
}

// What the popup started that left its process group (sudo puts the command
// in a session of its own on macOS) is ended too: desktop-round-9 found
// 12 osascript dialogs left after a burst whose popups had all been closed.
func TestPopupEndsWhatLeftItsGroup(t *testing.T) {
	if _, err := exec.LookPath("perl"); err != nil {
		t.Skip("no perl")
	}
	pidFile := filepath.Join(t.TempDir(), "child")
	cmd := exec.Command("/bin/sh", "-c", `perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' sleep 60 & echo $! > "$0"; wait`, pidFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := watchPopup(1, cmd)
	child := 0
	for i := 0; child == 0 && i < 50; i++ {
		b, _ := os.ReadFile(pidFile)
		child, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		time.Sleep(20 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("the popup's child never started")
	}
	// perl puts it in a session of its own: wait for that (slow on a busy machine).
	for i := 0; i < 250; i++ {
		if g, _ := syscall.Getpgid(child); g != cmd.Process.Pid {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if g, _ := syscall.Getpgid(child); g == cmd.Process.Pid {
		t.Fatal("the child didn't leave the popup's group: the test tests nothing")
	}
	p.End()
	for i := 0; !gone(child); i++ {
		if i > 50 {
			syscall.Kill(child, syscall.SIGKILL)
			t.Fatal("the child that left the popup's group is still running after End")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
