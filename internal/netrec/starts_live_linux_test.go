package netrec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Live, as root where the kernel's process connector can be reached: a sh
// that starts a sleep in the background and exits. The sleep is handed to
// init (or a subreaper), but the record knows it's the sh's; the person's
// own sleep started apart from it isn't.
func TestStartRecordLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := NewStarts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- WatchStarts(ctx, r, t.Logf, nil) }()
	deadline := time.Now().Add(3 * time.Second)
	for !r.Running() {
		select {
		case err := <-errc:
			t.Skipf("no process connector here: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the record didn't start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	other := exec.Command("sleep", "30")
	other.Start()
	defer other.Process.Kill()
	sh := exec.Command("sh", "-c", "sleep 31 & echo $!; sleep 0.5")
	out, err := sh.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Start(); err != nil {
		t.Fatal(err)
	}
	ct, err := procinfo.CreateTime(uint32(sh.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	var buf [32]byte
	n, _ := out.Read(buf[:])
	sh.Wait()
	var worker int
	for _, c := range buf[:n] {
		if c >= '0' && c <= '9' {
			worker = worker*10 + int(c-'0')
		}
	}
	defer func() {
		if p, err := os.FindProcess(worker); err == nil {
			p.Kill()
		}
	}()
	time.Sleep(200 * time.Millisecond) // (the reports come in after the fact)
	d, _ := procinfo.SinceBoot(ct)
	got := r.Offspring(uint32(sh.Process.Pid), BootClock(d), OffspringLimits{Depth: 6, Max: 64})
	found := false
	for _, o := range got {
		if o.PID == uint32(other.Process.Pid) {
			t.Fatalf("the other sleep was listed: %+v", got)
		}
		if int(o.PID) == worker && o.Running {
			found = true
			// Its start on the record is its start as /proc says.
			wct, _ := procinfo.CreateTime(o.PID)
			wd, _ := procinfo.SinceBoot(wct)
			if diff := o.Start.Sub(BootClock(wd)); diff > time.Second || diff < -time.Second {
				t.Fatalf("record start %v vs /proc %v", o.Start, BootClock(wd))
			}
		}
	}
	if !found {
		t.Fatalf("the detached sleep (pid %d) wasn't found: %+v", worker, got)
	}
}

// Live, as root: a double fork (`( cmd & )`, what det.sh-style scripts do):
// the subshell that started the worker exits at once, the worker is handed
// to init or a subreaper, and the record still finds it two generations down.
func TestStartRecordLiveDoubleFork(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := NewStarts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- WatchStarts(ctx, r, t.Logf, nil) }()
	deadline := time.Now().Add(3 * time.Second)
	for !r.Running() {
		select {
		case err := <-errc:
			t.Skipf("no process connector here: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the record didn't start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	sh := exec.Command("sh", "-c", "( sleep 33 & echo $! ); sleep 0.5")
	out, err := sh.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Start(); err != nil {
		t.Fatal(err)
	}
	ct, err := procinfo.CreateTime(uint32(sh.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	var buf [32]byte
	n, _ := out.Read(buf[:])
	sh.Wait()
	var worker int
	for _, c := range buf[:n] {
		if c >= '0' && c <= '9' {
			worker = worker*10 + int(c-'0')
		}
	}
	defer func() {
		if p, err := os.FindProcess(worker); err == nil {
			p.Kill()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	d, _ := procinfo.SinceBoot(ct)
	got := r.Offspring(uint32(sh.Process.Pid), BootClock(d), OffspringLimits{Depth: 6, Max: 64})
	for _, o := range got {
		if int(o.PID) == worker && o.Running && o.Depth == 2 {
			return
		}
	}
	t.Fatalf("the double-forked sleep (pid %d) wasn't found two generations down: %+v", worker, got)
}

// Live, as root: a program that runs for a moment and ends is still named
// by the record, from its exec report (a reader of your keys gone within a
// millisecond, 2026-12-10).
func TestStartRecordLiveNamesAQuickProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := NewStarts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	look := func(pid uint32) (string, string) { return ExecImage(pid), "" }
	go func() { errc <- WatchStarts(ctx, r, t.Logf, look) }()
	deadline := time.Now().Add(3 * time.Second)
	for !r.Running() {
		select {
		case err := <-errc:
			t.Skipf("no process connector here: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the record didn't start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true")
	}
	named := 0
	for i := 0; i < 20; i++ {
		c := exec.Command(truePath)
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // (the reports come in after the fact)
		var boot unix.Timespec
		unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot)
		if _, img, ok := r.StartOf(uint32(c.Process.Pid), BootClock(time.Duration(boot.Nano())).Add(-40*time.Millisecond)); ok && img != "" && filepath.Base(img) == filepath.Base(truePath) {
			named++
		}
	}
	// (The look races the program's end: nearly every one, never none.)
	if named < 10 {
		t.Fatalf("only %d of 20 quick programs named", named)
	}
}

// Live, as root where fanotify can report exec opens: with the files the
// programs run heard too (WatchExecFiles), a program that ends before its
// exec report is read is still named, by its file; never by what its
// process ran before (systemd-executor, 2026-12-10).
func TestStartRecordLiveNamesByExecFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := NewStarts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 2)
	// (No look at /proc at all: every exec is one that couldn't be seen.)
	look := func(pid uint32) (string, string) { return "", "" }
	go func() { errc <- WatchStarts(ctx, r, t.Logf, look) }()
	go func() { errc <- WatchExecFiles(ctx, r, t.Logf) }()
	deadline := time.Now().Add(3 * time.Second)
	for !r.Running() {
		select {
		case err := <-errc:
			t.Skipf("no process connector or exec reports here: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the record didn't start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	select {
	case err := <-errc:
		t.Skipf("no exec reports here: %v", err)
	default:
	}
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true")
	}
	if p, err := filepath.EvalSymlinks(truePath); err == nil {
		truePath = p
	}
	named, wrong := 0, 0
	for i := 0; i < 50; i++ {
		c := exec.Command(truePath)
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
		var boot unix.Timespec
		unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot)
		_, img, ok := r.StartOf(uint32(c.Process.Pid), BootClock(time.Duration(boot.Nano())).Add(-25*time.Millisecond))
		switch {
		case ok && img == truePath:
			named++
		case ok && img != "":
			wrong++
			t.Logf("try %d named %q", i, img)
		}
	}
	if wrong > 0 || named < 45 {
		t.Fatalf("%d of 50 named by their file, %d named wrong", named, wrong)
	}
}

// Live, by hand (ABA_QUITTER=<a program that runs its arguments in the
// background and quits at once>, as root): 100 tries of the try-29 shape,
// as the service runs the record (a look at /proc when each exec is
// reported), with and without the files programs run. Counts how often
// the quitter is named, left unknown, or named wrong.
func TestQuitterTries(t *testing.T) {
	quitter := os.Getenv("ABA_QUITTER")
	if quitter == "" || os.Geteuid() != 0 {
		t.Skip("by hand: ABA_QUITTER=<quitter>, as root")
	}
	for _, files := range []bool{false, true} {
		r := NewStarts()
		ctx, cancel := context.WithCancel(context.Background())
		look := func(pid uint32) (string, string) { return ExecImage(pid), "" }
		go WatchStarts(ctx, r, t.Logf, look)
		if files {
			go WatchExecFiles(ctx, r, t.Logf)
		}
		for !r.Running() {
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		named, unknown, wrong := 0, 0, map[string]int{}
		dir := t.TempDir()
		for i := 0; i < 100; i++ {
			pidFile := filepath.Join(dir, "sh.pid")
			os.Remove(pidFile)
			c := exec.Command(quitter, "/bin/sh", "-c", "echo $$ > "+pidFile+"; sleep 0.2")
			if err := c.Run(); err != nil {
				t.Fatal(err)
			}
			var sh int
			for j := 0; j < 100 && sh == 0; j++ {
				time.Sleep(5 * time.Millisecond)
				if b, err := os.ReadFile(pidFile); err == nil {
					sh, _ = strconv.Atoi(strings.TrimSpace(string(b)))
				}
			}
			time.Sleep(100 * time.Millisecond)
			var boot unix.Timespec
			unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot)
			start, _, ok := r.StartOf(uint32(sh), BootClock(time.Duration(boot.Nano())).Add(-50*time.Millisecond))
			got := r.Lineage(uint32(sh), start, 1)
			switch {
			case !ok || len(got) == 0:
				wrong["(no lineage)"]++
			case got[0].Image == quitter:
				named++
			case got[0].Unseen:
				unknown++
			default:
				wrong[got[0].Image]++
			}
		}
		cancel()
		t.Logf("exec files %v: of 100, %d named, %d unknown, wrong %v", files, named, unknown, wrong)
	}
}
