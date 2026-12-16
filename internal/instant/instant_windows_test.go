package instant

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStuckThreadsAndTick(t *testing.T) {
	ts, err := StuckThreads(0)
	if err != nil || len(ts) == 0 {
		t.Fatalf("StuckThreads: %d, %v", len(ts), err)
	}
	a := Tick()
	time.Sleep(100 * time.Millisecond)
	if d := Tick() - a; d < 3 || d > 20 {
		t.Fatalf("tick advanced %d in 100ms; expected ~6", d)
	}
}

// Deleting a bait, or opening it only to write, is reported like a read, with
// what the open asked for: that is what ransomware and wipers do to a file.
func TestDeleteAndWriteOpensAreReported(t *testing.T) {
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	os.WriteFile(bait, []byte("x"), 0o644)
	type open struct {
		intent Intent
		pids   []uint32
	}
	opens, others := make(chan open, 4), make(chan uint32, 4)
	w := &Watcher{Self: uint32(os.Getpid()),
		OnOpen:  func(_ string, _ time.Time, i Intent, pids []uint32) { opens <- open{i, pids} },
		OnOther: func(_ string, access uint32) { others <- access }}
	w.Sync([]string{bait})
	defer w.Stop()
	time.Sleep(100 * time.Millisecond)

	// An append from another process: it asks to write, not to read.
	app := exec.Command("cmd.exe", "/c", "echo y>>"+bait)
	if err := app.Run(); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-opens:
		// Windows doesn't always say what an open asked for; then it counts
		// as a read, which is reported just the same.
		t.Logf("write open reported as %v by %v (cmd was pid %d)", o.intent, o.pids, app.Process.Pid)
		if o.intent == Delete {
			t.Fatal("a write was taken for a delete")
		}
	case a := <-others:
		t.Fatalf("a write open was let through unreported (access 0x%x)", a)
	case <-time.After(5 * time.Second):
		t.Fatal("no break for the write")
	}
	time.Sleep(400 * time.Millisecond) // the guard is back on the bait

	// A delete from another process.
	del := exec.Command("cmd.exe", "/c", "del", "/q", bait)
	if err := del.Run(); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-opens:
		t.Logf("delete open reported as %v by %v (cmd was pid %d)", o.intent, o.pids, del.Process.Pid)
		if o.intent != Delete {
			t.Fatalf("a delete was reported as %v", o.intent)
		}
	case a := <-others:
		t.Fatalf("a delete open was let through unreported (access 0x%x)", a)
	case <-time.After(5 * time.Second):
		t.Fatal("no break for the delete")
	}
	if _, err := os.Stat(bait); !os.IsNotExist(err) {
		t.Fatal("delete didn't go through")
	}
	if !WantsContents(0x80000000) || !WantsContents(0x1) || WantsContents(0x00110080) {
		t.Fatal("WantsContents mask logic")
	}
	// Write data, append, delete and generic write change or destroy the
	// file; reading its permissions or changing its attributes doesn't.
	if !WantsChange(0x2) || !WantsChange(0x4) || !WantsChange(0x00010000) || !WantsChange(0x40000000) || WantsChange(0x00020000) || WantsChange(0x00000100) {
		t.Fatal("WantsChange mask logic")
	}
	if intentOf(0x00010080, true) != Delete || intentOf(0x40000000, true) != Write || intentOf(0x00010002, true) != Write ||
		intentOf(0x3, true) != Read || intentOf(0, false) != Read {
		t.Fatal("intentOf")
	}
}

// ABA reading its own bait (the health check does) must not be blamed on
// whatever other program happens to wake at that moment. Since the bait-open
// wave fix, ABA alone paused in an open is let go at once without asking
// who opened it (Done "ABA itself", no OnOpen): either way, nobody else.
func TestOwnReadIsNotBlamedOnOthers(t *testing.T) {
	for i := 0; i < 5; i++ {
		dir := t.TempDir()
		bait := filepath.Join(dir, "passwords.txt")
		os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)
		got := make(chan []uint32, 4)
		w := &Watcher{Self: uint32(os.Getpid()), OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) { got <- pids },
			OnDone: func(d Done) {
				if d.How == "ABA itself" {
					got <- nil
				}
			}}
		w.Sync([]string{bait})
		time.Sleep(100 * time.Millisecond)

		// Bystanders that keep starting short waits, like a busy program would.
		stop := make(chan struct{})
		var bys []*exec.Cmd
		for j := 0; j < 3; j++ {
			c := exec.Command("ping.exe", "-n", "4", "127.0.0.1")
			c.Start()
			bys = append(bys, c)
		}
		if _, err := os.ReadFile(bait); err != nil { // our own read
			t.Fatal(err)
		}
		select {
		case pids := <-got:
			if len(pids) != 0 {
				t.Fatalf("run %d: our own read was blamed on %v", i, pids)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("watcher never saw the open")
		}
		close(stop)
		for _, c := range bys {
			c.Process.Kill()
			c.Wait()
		}
		w.Stop()
	}
}

// A program already known to be sweeping is reported while it's still paused
// inside the open, before it can read anything.
func TestSuspectDecidedBeforeTheRead(t *testing.T) {
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)
	out := filepath.Join(dir, "out.txt")
	var reader *exec.Cmd
	type seen struct {
		pids    []uint32
		readYet bool
	}
	got := make(chan seen, 4)
	w := &Watcher{Self: uint32(os.Getpid()),
		Suspect: func(_ string, pids []uint32) uint32 {
			for _, p := range pids {
				if reader != nil && reader.Process != nil && p == uint32(reader.Process.Pid) {
					return p
				}
			}
			return 0
		},
		OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) {
			b, _ := os.ReadFile(out)
			got <- seen{pids, len(b) > 0}
		}}
	w.Sync([]string{bait})
	defer w.Stop()
	time.Sleep(100 * time.Millisecond)
	reader = exec.Command("cmd.exe", "/c", "type", bait, ">", out)
	reader.Start()
	defer reader.Wait()
	select {
	case s := <-got:
		if len(s.pids) != 1 || s.pids[0] != uint32(reader.Process.Pid) {
			t.Fatalf("reported %v, want the reader %d", s.pids, reader.Process.Pid)
		}
		if s.readYet {
			t.Fatal("the reader had already read the bait when it was reported")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("watcher never saw the open")
	}
}

// The CI hang taught us an innocent thread can start a long wait at the same
// moment as the opener (e.g. a runner reading a pipe). Only the opener wakes
// when ABA lets go, so only it may be reported.
func TestPinpointsOpenerNotBystander(t *testing.T) {
	const runs = 10
	exact := 0
	for i := 0; i < runs; i++ {
		dir := t.TempDir()
		bait := filepath.Join(dir, "passwords.txt")
		os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)

		got := make(chan []uint32, 4)
		w := &Watcher{Self: uint32(os.Getpid()), OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) { got <- pids }}
		w.Sync([]string{bait})
		time.Sleep(100 * time.Millisecond)

		// Bystander: blocks reading an empty pipe, started together with the reader.
		pr, pw, _ := os.Pipe()
		by := exec.Command("findstr.exe", "x")
		by.Stdin = pr
		reader := exec.Command("cmd.exe", "/c", "type", bait, ">", filepath.Join(dir, "out.txt"))
		by.Start()
		reader.Start()

		var pids []uint32
		select {
		case pids = <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("watcher never saw the open")
		}
		rpid, bpid := uint32(reader.Process.Pid), uint32(by.Process.Pid)
		hasReader, hasBystander := false, false
		for _, p := range pids {
			hasReader = hasReader || p == rpid
			hasBystander = hasBystander || p == bpid
		}
		if hasBystander {
			t.Fatalf("run %d: innocent bystander %d reported as the opener (%v)", i, bpid, pids)
		}
		if hasReader && len(pids) == 1 {
			exact++
		}
		t.Logf("run %d: reported %v (reader %d, bystander %d)", i, pids, rpid, bpid)
		reader.Wait()
		pw.Close()
		by.Wait()
		w.Stop()
	}
	t.Logf("reported exactly the reader in %d/%d runs; never the bystander", exact, runs)
	if exact < runs*7/10 {
		t.Fatalf("pinpointed the reader alone in only %d/%d runs", exact, runs)
	}
}

// A busy PC can wake a guard later than the three ticks FindStuck allows
// after the open (seen with ten stealers opening ten baits at once on a slow
// machine): the opener, paused in its open since before the guard woke, must
// still be named, and a bystander that started waiting just before it, still
// waiting, must not be.
func TestOpenerFoundWhenTheGuardWakesLate(t *testing.T) {
	const runs = 6
	exact := 0
	for i := 0; i < runs; i++ {
		dir := t.TempDir()
		bait := filepath.Join(dir, "passwords.txt")
		os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)

		got := make(chan []uint32, 4)
		w := &Watcher{Self: uint32(os.Getpid()), wakeLate: 150 * time.Millisecond, Logf: t.Logf,
			OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) { got <- pids }}
		w.Sync([]string{bait})
		time.Sleep(100 * time.Millisecond)

		// Bystander: starts blocking on an empty pipe a moment before the open,
		// inside the window the late guard looks back over.
		pr, pw, _ := os.Pipe()
		by := exec.Command("findstr.exe", "x")
		by.Stdin = pr
		by.Start()
		time.Sleep(50 * time.Millisecond)
		reader := exec.Command("cmd.exe", "/c", "type", bait, ">", filepath.Join(dir, "out.txt"))
		reader.Start()

		var pids []uint32
		select {
		case pids = <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("watcher never saw the open")
		}
		rpid, bpid := uint32(reader.Process.Pid), uint32(by.Process.Pid)
		for _, p := range pids {
			if p == bpid {
				t.Fatalf("run %d: bystander %d named as the opener (%v)", i, bpid, pids)
			}
		}
		if len(pids) == 1 && pids[0] == rpid {
			exact++
		}
		t.Logf("run %d: reported %v (reader %d, bystander %d)", i, pids, rpid, bpid)
		reader.Wait()
		pw.Close()
		by.Wait()
		w.Stop()
	}
	if exact < runs*2/3 {
		t.Fatalf("named the reader in only %d/%d runs with a late guard", exact, runs)
	}
}

// A guard never keeps an opener paused for long, whatever it's waiting for.
// Here the decision about a known suspect never comes back (PC round 4 saw a
// guard take 994 s): the reader still gets through after maxHold, and the
// guard says so.
func TestHoldEndsOnItsOwn(t *testing.T) {
	old := maxHold
	maxHold = time.Second
	defer func() { maxHold = old }()
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)
	out := filepath.Join(dir, "out.txt")
	stuck := make(chan struct{})
	var logs strings.Builder
	var logMu sync.Mutex
	var named []uint32
	w := &Watcher{Self: uint32(os.Getpid()),
		Suspect: func(_ string, pids []uint32) uint32 {
			<-stuck // a decision that hangs
			return 0
		},
		OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) {
			logMu.Lock()
			named = append(named, pids...)
			logMu.Unlock()
		},
		Logf: func(f string, a ...any) {
			logMu.Lock()
			fmt.Fprintf(&logs, f+"\n", a...)
			logMu.Unlock()
		}}
	w.Sync([]string{bait})
	defer func() { close(stuck); w.Stop() }() // Stop waits for the guard, which waits for the decision
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	reader := exec.Command("cmd.exe", "/c", "type", bait, ">", out)
	if err := reader.Run(); err != nil {
		t.Fatal(err)
	}
	// review-leftovers-2: the cap names the reader it let go (cmd.exe
	// opens the bait itself)
	time.Sleep(200 * time.Millisecond)
	logMu.Lock()
	got := append([]uint32(nil), named...)
	logMu.Unlock()
	if len(got) != 1 || got[0] != uint32(reader.Process.Pid) {
		t.Errorf("the cap named %v, want the reader %d", got, reader.Process.Pid)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the reader was held %v; the most is %v", d, maxHold)
	}
	if b, _ := os.ReadFile(out); len(b) == 0 {
		t.Fatal("the reader got nothing")
	}
	logMu.Lock()
	said := logs.String()
	logMu.Unlock()
	if !strings.Contains(said, "without being let go") {
		t.Fatalf("the guard didn't say it let go late:\n%s", said)
	}
}

// Releasing a guard is safe more than once and from two goroutines at once
// (its own and holdAtMost's timer).
func TestReleaseTwice(t *testing.T) {
	bait := filepath.Join(t.TempDir(), "passwords.txt")
	os.WriteFile(bait, []byte("x"), 0o644)
	g, err := Arm(bait)
	if err != nil {
		t.Fatal(err)
	}
	fired := make(chan struct{}, 1)
	g.holdAtMost(time.Millisecond, nil, func(capFired) { fired <- struct{}{} })
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); g.Release() }()
	}
	wg.Wait()
	g.Release()
	if g.Users() != nil {
		t.Fatal("a released guard still asks Windows")
	}
}

// skewedClock is the real clock, except that every reading after the first
// is skew later: to a cap started on it, its timer comes skew late, as after
// a stop of ABA or of the PC.
type skewedClock struct {
	realClock
	skew  time.Duration
	reads atomic.Int32
}

func (c *skewedClock) Now() time.Time {
	if c.reads.Add(1) == 1 {
		return time.Now()
	}
	return time.Now().Add(c.skew)
}

// After a stop longer than the cap, the cap comes late while the guard is
// still judging the opener (here: a decision that takes 1.5 s against a 1 s
// cap). The guard gets 2 s more: it finishes, lets go itself and names the
// reader; the cap never lets go of it unnamed.
func TestLateCapLetsTheGuardFinish(t *testing.T) {
	oldHold, oldClock := maxHold, theCapClock
	maxHold = time.Second
	theCapClock = &skewedClock{skew: 3 * time.Second}
	defer func() { maxHold, theCapClock = oldHold, oldClock }()
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)
	var logMu sync.Mutex
	var logs strings.Builder
	got := make(chan []uint32, 4)
	dones := make(chan Done, 4)
	w := &Watcher{Self: uint32(os.Getpid()),
		Suspect: func(string, []uint32) uint32 {
			time.Sleep(1500 * time.Millisecond) // still deciding when the cap is due
			return 0
		},
		OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) { got <- pids },
		OnDone: func(d Done) { dones <- d },
		Logf: func(f string, a ...any) {
			logMu.Lock()
			fmt.Fprintf(&logs, f+"\n", a...)
			logMu.Unlock()
		}}
	w.Sync([]string{bait})
	defer w.Stop()
	time.Sleep(100 * time.Millisecond)
	reader := exec.Command("cmd.exe", "/c", "type", bait, ">", filepath.Join(dir, "out.txt"))
	if err := reader.Run(); err != nil {
		t.Fatal(err)
	}
	var d Done
	select {
	case d = <-dones:
	case <-time.After(10 * time.Second):
		t.Fatal("the guard never finished")
	}
	logMu.Lock()
	said := logs.String()
	logMu.Unlock()
	if d.How != "judged" || len(d.PIDs) != 1 || d.PIDs[0] != uint32(reader.Process.Pid) {
		t.Fatalf("the guard: %+v, want judged with the reader %d\n%s", d, reader.Process.Pid, said)
	}
	if !strings.Contains(said, "the hold cap came") || strings.Contains(said, "let go now") {
		t.Fatalf("want the grace said, and no let go by the cap:\n%s", said)
	}
	select {
	case pids := <-got:
		if len(pids) != 1 || pids[0] != uint32(reader.Process.Pid) {
			t.Fatalf("reported %v, want the reader %d", pids, reader.Process.Pid)
		}
	default:
		t.Fatal("the reader wasn't reported")
	}
}

// A guard still busy when the late cap's grace is over is let go then, as
// before, and the line says so.
func TestLateCapGraceEnds(t *testing.T) {
	oldHold, oldClock := maxHold, theCapClock
	maxHold = time.Second
	theCapClock = &skewedClock{skew: 3 * time.Second}
	defer func() { maxHold, theCapClock = oldHold, oldClock }()
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	os.WriteFile(bait, []byte("email / hunter2\r\n"), 0o644)
	stuck := make(chan struct{})
	var logMu sync.Mutex
	var logs strings.Builder
	w := &Watcher{Self: uint32(os.Getpid()),
		Suspect: func(string, []uint32) uint32 { <-stuck; return 0 },
		Logf: func(f string, a ...any) {
			logMu.Lock()
			fmt.Fprintf(&logs, f+"\n", a...)
			logMu.Unlock()
		}}
	w.Sync([]string{bait})
	defer func() { close(stuck); w.Stop() }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	reader := exec.Command("cmd.exe", "/c", "type", bait, ">", filepath.Join(dir, "out.txt"))
	if err := reader.Run(); err != nil {
		t.Fatal(err)
	}
	held := time.Since(start)
	logMu.Lock()
	said := logs.String()
	logMu.Unlock()
	if held < maxHold+capGrace-200*time.Millisecond || held > maxHold+capGrace+3*time.Second {
		t.Fatalf("the reader was held %v; want about %v (the cap, then its grace)\n%s", held, maxHold+capGrace, said)
	}
	if !strings.Contains(said, "the hold cap came") || !strings.Contains(said, "after the hold cap came late; let go now") {
		t.Fatalf("want the grace and its end said:\n%s", said)
	}
}
