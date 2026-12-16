package netrec

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/etw"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Needs an elevated shell and the internet: ABA_INTEGRATION=1.
func TestWatchSeesWhatLeaves(t *testing.T) {
	if os.Getenv("ABA_INTEGRATION") == "" {
		t.Skip("set ABA_INTEGRATION=1 (elevated, online)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated shell")
	}
	sessionName = SessionName + " (test)"
	r := New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Watch(ctx, r, t.Logf) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("watch: %v", err)
		}
		if r.Status().Running {
			t.Error("still running after it stopped")
		}
	}()
	for i := 0; !r.Status().Running; i++ {
		if i > 100 {
			t.Fatalf("not running: %s", r.Status().Why)
		}
		time.Sleep(50 * time.Millisecond)
	}
	from := time.Now()

	// Loopback: never kept.
	if l, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		go func() {
			if c, err := l.Accept(); err == nil {
				io.Copy(io.Discard, c)
			}
		}()
		if c, err := net.Dial("tcp", l.Addr().String()); err == nil {
			c.Write([]byte("loopback"))
			c.Close()
		}
		defer l.Close()
	}

	// This process: a request to example.com.
	c, err := net.DialTimeout("tcp", "example.com:80", 10*time.Second)
	if err != nil {
		t.Skipf("offline? %v", err)
	}
	req := "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
	c.Write([]byte(req))
	io.Copy(io.Discard, c)
	c.Close()

	// A program it starts: curl, to example.org.
	cmd := exec.Command(`C:\Windows\System32\curl.exe`, "-s", "-o", "NUL", "http://example.org/")
	if err := cmd.Run(); err != nil {
		t.Logf("curl: %v", err)
	}
	child := uint32(cmd.ProcessState.Pid())

	self := uint32(os.Getpid())
	start, err := procinfo.StartedAt(self)
	if err != nil {
		t.Fatal(err)
	}
	res := r.Query(Query{Members: []Member{{PID: self, Start: start}}, From: start, To: time.Now()})
	if res.Behind {
		t.Error("couldn't catch up")
	}
	if len(res.Lapses) > 0 {
		t.Logf("lapses: %+v", res.Lapses)
	}
	var mine, curl bool
	for _, s := range res.Sends {
		t.Logf("pid %d %s via %q %s first %s bytes %d sends %d conns %d", s.PID, s.Image, s.Via, s.Where(), s.First.Format("15:04:05.000"), s.Bytes, s.Sends, s.Conns)
		if s.Remote.Addr().IsLoopback() {
			t.Errorf("loopback kept: %+v", s)
		}
		if s.PID == self && s.Remote.Port() == 80 && s.Bytes >= int64(len(req)) && s.Conns >= 1 {
			mine = true
			if s.Name != "example.com" {
				t.Errorf("name: %q", s.Name)
			}
			if s.First.Before(from.Add(-time.Second)) || s.First.After(time.Now()) {
				t.Errorf("time: %s (asked at %s)", s.First, from)
			}
		}
		if s.PID == child && s.Remote.Port() == 80 {
			curl = true
			if !strings.Contains(s.Via, "started by") || !strings.EqualFold(s.Image, "curl.exe") {
				t.Errorf("curl: via %q image %q", s.Via, s.Image)
			}
		}
	}
	if !mine {
		t.Error("its own request to example.com wasn't recorded")
	}
	if !curl {
		t.Error("curl's request (a program it started) wasn't recorded")
		r.mu.Lock()
		for _, p := range r.procs[child] {
			t.Logf("curl in the record: %+v", *p)
			for a, d := range p.dests {
				t.Logf("  %s %+v", a, *d)
			}
		}
		r.mu.Unlock()
	}
	st := r.Status()
	t.Logf("status: %+v", st)
}

// What a launcher that has exited started is still tied to it, by its full
// path (issue #101: a fake app starts Java detached and closes). Here cmd.exe
// starts ping.exe on its own ("start /b") and exits. Needs an elevated
// shell (no internet): ABA_INTEGRATION=1.
func TestWatchKeepsWhoStartedWhat(t *testing.T) {
	if os.Getenv("ABA_INTEGRATION") == "" {
		t.Skip("set ABA_INTEGRATION=1 (elevated)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated shell")
	}
	sessionName = SessionName + " (test)"
	r := New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Watch(ctx, r, t.Logf) }()
	defer func() { cancel(); <-done }()
	for i := 0; !r.Status().Running; i++ {
		if i > 100 {
			t.Fatalf("not running: %s", r.Status().Why)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cmd := exec.Command(`C:\Windows\System32\cmd.exe`)
	// (As typed: Go's own quoting of the arguments would garble start's "".)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /c start "" /b C:\Windows\System32\PING.EXE -n 20 127.0.0.1 >NUL`}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	launcher := uint32(cmd.ProcessState.Pid())
	var ping procinfo.Entry
	for i := 0; i < 50 && ping.PID == 0; i++ {
		snap, _ := procinfo.Snapshot()
		for _, e := range snap {
			if e.PPID == launcher && strings.EqualFold(e.Exe, "PING.EXE") {
				ping = e
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ping.PID == 0 {
		t.Fatal("ping didn't start")
	}
	defer procinfo.KillTree(ping.PID)
	if live := procinfo.Ancestors(ping.PID, 6); len(live) != 0 {
		t.Logf("running chain (cmd.exe gone, its PID perhaps reused): %+v", live)
	}
	time.Sleep(2 * time.Second) // (cmd.exe's exit reaching the record)
	got := r.Lineage(ping.PID, etw.FileTime(ping.CreateTime), 6)
	t.Logf("lineage: %+v", got)
	if len(got) < 2 || got[0].PID != launcher || !strings.EqualFold(got[0].Image, `C:\Windows\System32\cmd.exe`) || got[0].Exit.IsZero() {
		t.Fatalf("cmd.exe, exited, by its path first: %+v", got)
	}
	if got[1].PID != uint32(os.Getpid()) || !strings.HasSuffix(strings.ToLower(got[1].Image), ".exe") || !strings.Contains(got[1].Image, `\`) {
		t.Fatalf("then this test, still running: %+v", got[1])
	}
}

// A COM surrogate's command line is read as it starts and kept with it
// (see commandLineOf), for one heard starting and for one running when the
// record began. Stood in for here by cmd.exe and this test itself.
func TestWatchKeepsACommandLine(t *testing.T) {
	if os.Getenv("ABA_INTEGRATION") == "" {
		t.Skip("set ABA_INTEGRATION=1 (elevated)")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated shell")
	}
	self, _ := os.Executable()
	selfName := strings.ToLower(filepath.Base(self))
	commandLineOf["cmd.exe"], commandLineOf[selfName] = true, true
	defer func() { delete(commandLineOf, "cmd.exe"); delete(commandLineOf, selfName) }()
	sessionName = SessionName + " (test)"
	r := New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Watch(ctx, r, t.Logf) }()
	defer func() { cancel(); <-done }()
	for i := 0; !r.Status().Running; i++ {
		if i > 100 {
			t.Fatalf("not running: %s", r.Status().Why)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cmd := exec.Command(`C:\Windows\System32\cmd.exe`)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /c C:\Windows\System32\PING.EXE -n 6 127.0.0.1 >NUL`}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	launcher := uint32(cmd.Process.Pid)
	var ping procinfo.Entry
	for i := 0; i < 50 && ping.PID == 0; i++ {
		snap, _ := procinfo.Snapshot()
		for _, e := range snap {
			if e.PPID == launcher && strings.EqualFold(e.Exe, "PING.EXE") {
				ping = e
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ping.PID == 0 {
		t.Fatal("ping didn't start")
	}
	time.Sleep(2 * time.Second) // (cmd.exe's start reaching the record)
	got := r.Lineage(ping.PID, etw.FileTime(ping.CreateTime), 6)
	t.Logf("lineage: %+v", got)
	if len(got) < 2 || got[0].PID != launcher || !strings.Contains(got[0].CmdLine, `PING.EXE -n 6`) {
		t.Fatalf("cmd.exe with its command line: %+v", got)
	}
	if got[1].PID != uint32(os.Getpid()) || got[1].CmdLine == "" {
		t.Fatalf("this test, running when the record began, with its command line: %+v", got[1])
	}
}

func TestLayouts(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit only")
	}
	if n := unsafe.Sizeof(etw.EventRecord{}); n != 112 {
		t.Errorf("EVENT_RECORD is %d bytes, want 112", n)
	}
}
