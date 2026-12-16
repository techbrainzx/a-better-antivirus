package instant

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// walk is the helper's "walk": read each file in ABA_TEST_WALK (separated
// by "|") in turn, a moment apart, like a search indexer or a backup going
// over the baits; then stay a moment.
func walk() int {
	for _, f := range strings.Split(os.Getenv("ABA_TEST_WALK"), "|") {
		if _, err := os.ReadFile(f); err != nil {
			return 1
		}
		time.Sleep(300 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	return 0
}

// waveWatch guards files with a Wave, and gathers what the guards say.
type waveWatch struct {
	w     *Watcher
	wave  *Wave
	mu    sync.Mutex
	done  []Done
	opens []opened
	lg    *watchLog
}

func newWaveWatch(t *testing.T, files []string, onOpen func(pids []uint32)) *waveWatch {
	t.Helper()
	ww := &waveWatch{lg: &watchLog{}}
	ww.wave = &Wave{Logf: ww.lg.add}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the watcher logged:\n%s", ww.lg)
		}
	})
	ww.w = &Watcher{Self: uint32(os.Getpid()), Logf: ww.lg.add, Wave: ww.wave,
		OnOpen: func(_ string, _ time.Time, _ Intent, pids []uint32) {
			ww.mu.Lock()
			ww.opens = append(ww.opens, opened{pids: pids})
			ww.mu.Unlock()
			if onOpen != nil {
				onOpen(pids)
			}
		},
		OnDone: func(d Done) {
			ww.mu.Lock()
			ww.done = append(ww.done, d)
			ww.mu.Unlock()
		}}
	ww.w.Sync(files)
	t.Cleanup(ww.w.Stop)
	for deadline := time.Now().Add(10 * time.Second); ww.w.Armed() < len(files); {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d guards armed", ww.w.Armed(), len(files))
		}
		time.Sleep(20 * time.Millisecond)
	}
	return ww
}

func (ww *waveWatch) dones() []Done {
	ww.mu.Lock()
	defer ww.mu.Unlock()
	return append([]Done(nil), ww.done...)
}

func (ww *waveWatch) waitDone(t *testing.T, n int, within time.Duration) []Done {
	t.Helper()
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if d := ww.dones(); len(d) >= n {
			return d
		}
	}
	d := ww.dones()
	t.Fatalf("%d opens handled, want %d: %+v", len(d), n, d)
	return nil
}

func baitFiles(t *testing.T, n int) []string {
	dir := t.TempDir()
	var files []string
	for i := 0; i < n; i++ {
		f := filepath.Join(dir, fmt.Sprintf("bait-%02d.txt", i))
		if err := os.WriteFile(f, []byte("email / hunter2\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

// ABA's own look at a bait (its health check reads the tripwire), when
// announced, is let go at once: no list of threads, no turn, no question to
// Windows. Round 6: unannounced, each such look was held 1 s, then 44 s.
func TestOwnLookIsLetGoAtOnce(t *testing.T) {
	files := baitFiles(t, 1)
	ww := newWaveWatch(t, files, nil)
	done := ww.w.Own(files[0])
	if _, err := os.ReadFile(files[0]); err != nil {
		t.Fatal(err)
	}
	done()
	d := ww.waitDone(t, 1, 5*time.Second)[0]
	if d.How != "ABA itself" || d.Find != 0 || d.Held > 300*time.Millisecond {
		t.Fatalf("ABA's own look: %+v", d)
	}
	ww.mu.Lock()
	n := len(ww.opens)
	ww.mu.Unlock()
	if n != 0 {
		t.Fatalf("ABA's own look was reported as an open: %+v", ww.opens)
	}
	if ww.w.owning(files[0]) {
		t.Fatal("the mark outlived ABA's open")
	}
}

// A harmless reader walking the baits (an indexer, a backup) is judged in
// full at its first open; after that, its opens are passed at once, still
// reported (so a reader that turns into a sweep is frozen then), and the
// time each is held stays flat.
func TestHarmlessWalkIsPassed(t *testing.T) {
	files := baitFiles(t, 8)
	var ww *waveWatch
	ww = newWaveWatch(t, files, func(pids []uint32) {
		// The service: judged harmless (a service, a protected process).
		for _, p := range pids {
			ct, _ := procinfo.CreateTime(p)
			ww.wave.Harmless(Reader{PID: p, Created: ct})
		}
	})
	c := exec.Command(os.Args[0], files[0])
	c.Env = append(os.Environ(), "ABA_TEST_OPEN=walk", "ABA_TEST_WALK="+strings.Join(files, "|"))
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	ds := ww.waitDone(t, len(files), 30*time.Second)
	pid := uint32(c.Process.Pid)
	if ds[0].How != "judged" || len(ds[0].PIDs) != 1 || ds[0].PIDs[0] != pid {
		t.Fatalf("first open: %+v, want judged in full, reader %d", ds[0], pid)
	}
	passed := 0
	var most time.Duration
	for _, d := range ds[1:] {
		if d.How == "passed" && len(d.PIDs) == 1 && d.PIDs[0] == pid {
			passed++
			if d.Held > most {
				most = d.Held
			}
		}
	}
	t.Logf("first open held %d ms (find %d ms); %d of %d later opens passed, the longest held %d ms", ds[0].Held.Milliseconds(), ds[0].Find.Milliseconds(), passed, len(ds)-1, most.Milliseconds())
	if passed < len(files)-2 { // (one may race the guard's re-arm)
		t.Fatalf("only %d of %d later opens passed: %+v", passed, len(files)-1, ds)
	}
	if most > ds[0].Held+500*time.Millisecond && most > time.Second {
		t.Fatalf("a passed open was held %d ms, longer than the full first one (%d ms)", most.Milliseconds(), ds[0].Held.Milliseconds())
	}
	ww.mu.Lock()
	reported := len(ww.opens)
	ww.mu.Unlock()
	if reported < passed+1 {
		t.Fatalf("passed opens weren't reported: %d reports for %d opens", reported, passed+1)
	}
}

// When Windows answers slowly (round 6: finding who's paused took 1 s, then
// 4-44 s), the guards stop asking: after two slow answers, opens are let go
// at once, and no open is ever held past the cap.
func TestSlowAnswersAreShed(t *testing.T) {
	files := baitFiles(t, 4)
	ww := newWaveWatch(t, files, nil)
	testLookDelay = 1600 * time.Millisecond // two lists: about 3.2 s to find who's paused
	defer func() { testLookDelay = 0 }()
	for i, f := range files {
		if _, err := os.ReadFile(f); err != nil {
			t.Fatal(err)
		}
		ww.waitDone(t, i+1, maxHold+10*time.Second)
	}
	ds := ww.dones()
	for _, d := range ds {
		t.Logf("%s: %s (%s), held %d ms, find %d ms", filepath.Base(d.Path), d.How, d.Mode, d.Held.Milliseconds(), d.Find.Milliseconds())
		if d.Held > maxHold+time.Second {
			t.Fatalf("an open was held %d ms, past the %d s cap", d.Held.Milliseconds(), int(maxHold/time.Second))
		}
	}
	if ds[2].How != "shed" || ds[3].How != "shed" || ds[3].Held > 500*time.Millisecond {
		t.Fatalf("after two slow answers the opens weren't let go at once: %+v", ds)
	}
	if !strings.Contains(ww.lg.String(), "letting bait opens go at once") {
		t.Fatal("shedding wasn't said")
	}
}

// Issue #149's burst (many programs opening baits at the same instant) is
// still pinpointed reader by reader while a harmless reader is passing: the
// unknown readers aren't passed, they get the full job.
func TestBurstPinpointedDuringAHarmlessWave(t *testing.T) {
	wave := &Wave{}
	// A harmless reader at work (this test process's parent stands in: it
	// opens none of the files, so it's only on the list).
	pp := uint32(os.Getppid())
	ct, _ := procinfo.CreateTime(pp)
	wave.Harmless(Reader{PID: pp, Created: ct})
	if wave.Mode() != Pass {
		t.Fatal("no harmless reader on the list")
	}
	burstTest(t, wave)
}

// A slow answer caused by one program's threads is never taken for a slow
// PC: the guards go on judging every open in full.
func TestThreadStormIsNotShed(t *testing.T) {
	files := baitFiles(t, 4)
	ww := newWaveWatch(t, files, nil)
	testLookDelay = 1600 * time.Millisecond // as TestSlowAnswersAreShed
	testStorm = Storm{PID: 4242, Threads: 60000}
	defer func() { testLookDelay, testStorm = 0, Storm{} }()
	for i, f := range files {
		if _, err := os.ReadFile(f); err != nil {
			t.Fatal(err)
		}
		ww.waitDone(t, i+1, maxHold+10*time.Second)
	}
	for _, d := range ww.dones() {
		t.Logf("%s: %s (%s), held %d ms", filepath.Base(d.Path), d.How, d.Mode, d.Held.Milliseconds())
		if d.How == "shed" || d.Mode == Shed {
			t.Fatalf("an open was shed while one program made the answers slow: %+v", d)
		}
	}
	if !strings.Contains(ww.lg.String(), "pid 4242 runs 60000 threads") || strings.Contains(ww.lg.String(), "letting bait opens go at once") {
		t.Fatalf("log: %s", ww.lg.String())
	}
}

// A harmless reader's walk while finding who's paused takes longer than a
// Pass's short look: every open still waits for the answer (never let go
// unjudged), and the wait isn't counted as slower than it was.
func TestSlowPassLookStillAnswers(t *testing.T) {
	files := baitFiles(t, 6)
	var ww *waveWatch
	ww = newWaveWatch(t, files, func(pids []uint32) {
		for _, p := range pids {
			ct, _ := procinfo.CreateTime(p)
			ww.wave.Harmless(Reader{PID: p, Created: ct})
		}
	})
	testLookDelay = 700 * time.Millisecond // two lists: about 1.4 s, past passLook, under slowAnswer
	defer func() { testLookDelay = 0 }()
	c := exec.Command(os.Args[0], files[0])
	c.Env = append(os.Environ(), "ABA_TEST_OPEN=walk", "ABA_TEST_WALK="+strings.Join(files, "|"))
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	ds := ww.waitDone(t, len(files), 60*time.Second)
	for _, d := range ds {
		t.Logf("%s: %s (%s), held %d ms, find %d ms", filepath.Base(d.Path), d.How, d.Mode, d.Held.Milliseconds(), d.Find.Milliseconds())
		if d.How == "shed" || d.Mode == Shed {
			t.Fatalf("an open went unjudged: %+v", d)
		}
	}
	if strings.Contains(ww.lg.String(), "letting bait opens go at once") {
		t.Fatal("a look of 1.4 s was taken for a slow PC")
	}
}

// Security review 2026-12-14, U01: answers slow because ABA waited for the
// processor (other programs kept it busy), not because its own look was
// slow, never pause the guards: every open is still judged in full.
func TestStarvedLookIsNotShed(t *testing.T) {
	files := baitFiles(t, 4)
	ww := newWaveWatch(t, files, nil)
	testLookDelay, testLookStarved = 1600*time.Millisecond, true // as TestSlowAnswersAreShed, but waiting
	defer func() { testLookDelay, testLookStarved = 0, false }()
	for i, f := range files {
		if _, err := os.ReadFile(f); err != nil {
			t.Fatal(err)
		}
		ww.waitDone(t, i+1, maxHold+10*time.Second)
	}
	for _, d := range ww.dones() {
		t.Logf("%s: %s (%s), held %d ms", filepath.Base(d.Path), d.How, d.Mode, d.Held.Milliseconds())
		if d.How == "shed" || d.Mode == Shed {
			t.Fatalf("an open was let go unjudged while ABA was starved: %+v", d)
		}
	}
	if !strings.Contains(ww.lg.String(), "other programs kept the processor busy") || strings.Contains(ww.lg.String(), "letting bait opens go at once") {
		t.Fatalf("log: %s", ww.lg.String())
	}
}
