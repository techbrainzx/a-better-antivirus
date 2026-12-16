package procinfo

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A thread number from an old list of a frozen program's threads, given
// since to a thread of ABA's own service (2026-12-10 stall), must never be
// suspended by the re-freeze. Here the "frozen program" is another process
// (a busy child), and the number is one of this process's own threads.
// (Before openThreadOf, refreeze suspended this thread: the test saw a
// suspend count of 1.)
func TestRefreezeNeverSuspendsAReusedThreadNumber(t *testing.T) {
	c, _ := busyChild(t)
	pid := uint32(c.Process.Pid)
	ct, err := CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	tid := make(chan uint32)
	stop := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tid <- windows.GetCurrentThreadId()
		<-stop // (blocked in Go: a suspension would show as a count, not a hang)
	}()
	mine := <-tid
	defer close(stop)
	refreeze(pid, ct, []SysThread{{PID: pid, TID: mine}})
	h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, mine)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	n, err := windows.ResumeThread(h) // (the count before: undoes a wrong suspension)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("refreeze suspended a thread of this process (count %d) for another process's thread number", n)
	}
	runMu.Lock()
	got := extra[HoldName(pid, ct)]
	delete(extra, HoldName(pid, ct))
	runMu.Unlock()
	if len(got) != 0 {
		t.Fatalf("refreeze noted %v as suspended", got)
	}
}

// Freeze, Suspend and Hold refuse ABA's own process and a helper marked
// with Protect, which goes on running.
func TestFreezeRefusesProtected(t *testing.T) {
	if err := Freeze(uint32(os.Getpid())); !errors.Is(err, ErrProtected) {
		t.Fatalf("Freeze of this process: %v", err)
	}
	c, running := busyChild(t)
	pid := uint32(c.Process.Pid)
	Protect(pid)
	defer Unprotect(pid)
	if err := Freeze(pid); !errors.Is(err, ErrProtected) {
		t.Fatalf("Freeze of a protected helper: %v", err)
	}
	if err := Suspend(pid); !errors.Is(err, ErrProtected) {
		t.Fatalf("Suspend of a protected helper: %v", err)
	}
	ct, _ := CreateTime(pid)
	if err := Hold(pid, ct); !errors.Is(err, ErrProtected) {
		t.Fatalf("Hold of a protected helper: %v", err)
	}
	if !running() {
		t.Fatal("the protected helper was stopped")
	}
}

// The re-freeze watch looks at a process by its number and its start time:
// another process with the number (the frozen one ended and Windows gave
// the number out again) is gone to it, never stopped in its place.
func TestRunnableIsTheSameProcess(t *testing.T) {
	pid := uint32(os.Getpid())
	ct, err := CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	if _, all, err := runnable(pid, ct); err != nil || len(all) == 0 {
		t.Fatalf("this process by its own start time: %d threads, %v", len(all), err)
	}
	if run, all, _ := runnable(pid, ct+1); len(run) != 0 || len(all) != 0 {
		t.Fatalf("another start time: %d running, %d threads", len(run), len(all))
	}
}

// A process that exited while the program that started it still holds it
// (exec.Cmd until Wait, a starter in the test) is Exited, though Windows
// still gives its start time; a running one isn't.
func TestExitedWhileHeldOpen(t *testing.T) {
	c := exec.Command("cmd.exe", "/c", "exit 0")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(c.Process.Pid)
	time.Sleep(time.Second)
	if _, err := CreateTime(pid); err != nil {
		t.Skipf("the process is gone already (%v): nothing held it", err)
	}
	if !Exited(pid) || Alive(pid, 0) {
		t.Fatalf("exited, held open: Exited %v Alive %v", Exited(pid), Alive(pid, 0))
	}
	c.Wait()
	r := exec.Command("ping.exe", "-n", "3", "127.0.0.1")
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Wait()
	if Exited(uint32(r.Process.Pid)) {
		t.Fatal("a running process is Exited")
	}
}
