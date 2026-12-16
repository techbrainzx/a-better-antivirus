package instant

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// readQuit is the helper's "read-quit": read path, leave path+".got" behind,
// exit at once (findstr.exe on a one-line bait, test 2026-12-10).
func readQuit(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 1
	}
	os.WriteFile(path+".got", b, 0o644)
	return 0
}

// starter is the helper's "starter": run findstr.exe on path and wait for
// its output, as a program that starts a tool on a bait does.
func starter(path string) int {
	out, err := exec.Command(`C:\Windows\System32\findstr.exe`, ".", path).Output()
	if err != nil || len(out) == 0 {
		return 1
	}
	return 0
}

func oneBait(t *testing.T) string {
	bait := filepath.Join(t.TempDir(), "pass.txt")
	if err := os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return bait
}

func armed(t *testing.T, w *Watcher, n int) {
	for deadline := time.Now().Add(10 * time.Second); w.Armed() < n; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("guard not armed")
		}
	}
}

// (a) A tool that reads a one-line bait and exits at once is still there,
// stopped, while ABA decides about it, and hasn't read the bait: the order
// is hold, name, decide, and only then go on. Test 2026-12-10: findstr.exe
// was named after 80 ms and had read and exited by the time ABA looked.
func TestReaderHeldAcrossTheDecision(t *testing.T) {
	const runs = 5
	for i := 0; i < runs; i++ {
		bait := oneBait(t)
		type seen struct {
			pids          []uint32
			alive, gotYet bool
		}
		got := make(chan seen, 4)
		w := &Watcher{Self: uint32(os.Getpid()), Logf: t.Logf,
			OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) {
				time.Sleep(400 * time.Millisecond) // the decision (a signature check on a slow PC)
				s := seen{pids: pids}
				if len(pids) == 1 {
					s.alive = procinfo.Alive(pids[0], 0)
				}
				_, err := os.Stat(bait + ".got")
				s.gotYet = err == nil
				got <- s
			}}
		w.Sync([]string{bait})
		armed(t, w, 1)
		c := exec.Command(os.Args[0], bait)
		c.Env = append(os.Environ(), "ABA_TEST_OPEN=read-quit")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		var s seen
		select {
		case s = <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("the open was never reported")
		}
		c.Wait()
		w.Stop()
		if len(s.pids) != 1 || s.pids[0] != uint32(c.Process.Pid) {
			t.Fatalf("run %d: reported %v, want the reader %d", i, s.pids, c.Process.Pid)
		}
		if !s.alive || s.gotYet {
			t.Fatalf("run %d: while ABA decided, the reader was alive %v and had read the bait %v; want alive, not read", i, s.alive, s.gotYet)
		}
		if _, err := os.Stat(bait + ".got"); err != nil {
			t.Fatalf("run %d: the reader never went on after the decision", i)
		}
	}
}

// (d) A program that starts a tool on a bait and waits for its output
// (control 4: a script's findstr): only the tool is named. Before, the
// tool ran when let go, wrote, and its starter woke in the same moment:
// "all woke at once", nobody named, left to the event log.
func TestToolNamedNotItsWaitingStarter(t *testing.T) {
	const runs = 5
	named := 0
	for i := 0; i < runs; i++ {
		bait := oneBait(t)
		got := make(chan []uint32, 4)
		w := &Watcher{Self: uint32(os.Getpid()), Logf: t.Logf,
			OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) { got <- pids }}
		w.Sync([]string{bait})
		armed(t, w, 1)
		c := exec.Command(os.Args[0], bait)
		c.Env = append(os.Environ(), "ABA_TEST_OPEN=starter")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		var pids []uint32
		select {
		case pids = <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("the open was never reported")
		}
		c.Wait()
		w.Stop()
		if hasPID(pids, uint32(c.Process.Pid)) {
			t.Fatalf("run %d: the starter %d was named for its tool's read: %v", i, c.Process.Pid, pids)
		}
		if len(pids) == 1 {
			if img, _ := SeenImage(pids[0], 0); strings.EqualFold(filepath.Base(img), "findstr.exe") {
				named++
			}
		}
		t.Logf("run %d: reported %v (starter %d)", i, pids, c.Process.Pid)
	}
	if named < runs {
		t.Fatalf("findstr.exe named alone in %d of %d runs", named, runs)
	}
}

// (b) A reader that quit before it was handed over (here: not held, and
// ABA slow to hand it over), while the program that started it still holds
// it (Windows keeps the process, with its start time, but no longer says its
// program): handed over as a reader that quit, with its program as read
// while it was paused, never as an unknown one.
func TestReaderThatQuitIsHandedOverWithItsName(t *testing.T) {
	testNoReaderHold, testHandOverDelay = true, 500*time.Millisecond
	defer func() { testNoReaderHold, testHandOverDelay = false, 0 }()
	bait := oneBait(t)
	var mu sync.Mutex
	var gone []Gone
	var opens [][]uint32
	w := &Watcher{Self: uint32(os.Getpid()), Logf: t.Logf,
		OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) {
			for _, pid := range pids {
				img, err := procinfo.ImagePath(pid)
				t.Logf("open handed over: pid %d, %s %v", pid, img, err)
			}
			mu.Lock()
			opens = append(opens, pids)
			mu.Unlock()
		},
		OnGone: func(g Gone) {
			t.Logf("handed over as gone: %+v", g)
			mu.Lock()
			gone = append(gone, g)
			mu.Unlock()
		}}
	w.Sync([]string{bait})
	defer w.Stop()
	armed(t, w, 1)
	c := exec.Command(os.Args[0], bait)
	c.Env = append(os.Environ(), "ABA_TEST_OPEN=read-quit")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	// (c holds the reader's process until Wait: like the starter in the test.)
	defer c.Wait()
	// (Other programs open files in Temp too: a scan of the new bait, an
	// indexer. Only the reader's hand-over counts.)
	reader := uint32(c.Process.Pid)
	var mine []Gone
	var asOpen bool
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && len(mine) == 0 && !asOpen; time.Sleep(50 * time.Millisecond) {
		mu.Lock()
		mine = nil
		for _, g := range gone {
			if g.PID == reader {
				mine = append(mine, g)
			}
		}
		for _, p := range opens {
			asOpen = asOpen || hasPID(p, reader)
		}
		mu.Unlock()
	}
	mu.Lock()
	defer mu.Unlock()
	if asOpen || len(mine) != 1 {
		t.Fatalf("the reader %d: handed over as gone %v, as an open %v (all opens %v); want it once, as a reader that quit", reader, mine, asOpen, opens)
	}
	g := mine[0]
	if g.PID != uint32(c.Process.Pid) || g.Created == 0 || !strings.EqualFold(filepath.Base(g.Image), filepath.Base(os.Args[0])) || g.Path != bait {
		t.Fatalf("reader that quit: %+v, want pid %d, its start, image %s", g, c.Process.Pid, os.Args[0])
	}
}

// A thread held while ABA decides stays suspended if ABA's service dies
// before it lets go (Windows lets go of an oplock then, not of a
// suspension): the record lets the next service let go of it, and only of
// that very thread.
func TestHeldRecordLetsGoAfterAStop(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "held-readers.txt")
	old := HeldRecord
	HeldRecord = rec
	defer func() { HeldRecord = old }()
	pr, pw, _ := os.Pipe()
	by := exec.Command("findstr.exe", "x")
	by.Stdin = pr
	if err := by.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { pw.Close(); by.Wait() }()
	time.Sleep(300 * time.Millisecond)
	ts, err := StuckThreads(0)
	if err != nil {
		t.Fatal(err)
	}
	var k [2]uint32
	for _, th := range ts {
		if th.PID == uint32(by.Process.Pid) {
			k = [2]uint32{th.PID, th.TID}
		}
	}
	if k[0] == 0 {
		t.Fatal("findstr isn't waiting on its input")
	}
	h, ok := openThread(k)
	if !ok {
		t.Fatal("can't open its thread")
	}
	writeHeld()
	procSuspendThread.Call(uintptr(h))
	windows.CloseHandle(h) // the service dies here: its handle goes, the suspension stays
	heldMu.Lock()
	heldNow = map[[2]uint32]int64{} // (a new service remembers nothing)
	heldMu.Unlock()
	if n, err := ResumeLeftHeld(rec); n != 1 || err != nil {
		t.Fatalf("let go of %d threads (%v), want 1", n, err)
	}
	if _, err := os.Stat(rec); err == nil {
		t.Fatal("the record is still there")
	}
	h2, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, k[1])
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h2)
	prev, _, _ := procSuspendThread.Call(uintptr(h2))
	windows.ResumeThread(h2)
	if prev != 0 {
		t.Fatalf("the thread was still suspended (count %d)", prev)
	}
}

// A record cut short at start lets go of nothing, says so, and is gone.
func TestDamagedHeldRecordLetsGoOfNothing(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "held-readers.txt")
	whole := formatHeld([]heldLine{{PID: uint32(os.Getpid()), TID: windows.GetCurrentThreadId(), Start: 1}})
	if err := os.WriteFile(rec, []byte(whole[:len(whole)-4]), 0o600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(rec+".tmp", []byte(whole), 0o600)
	if n, err := ResumeLeftHeld(rec); n != 0 || err == nil {
		t.Fatalf("let go of %d (%v), want none and an error", n, err)
	}
	for _, f := range []string{rec, rec + ".tmp"} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s still there (%v)", f, err)
		}
	}
	if n, err := ResumeLeftHeld(rec); n != 0 || err != nil {
		t.Fatalf("no record: %d %v", n, err)
	}
}
