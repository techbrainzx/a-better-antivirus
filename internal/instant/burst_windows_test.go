package instant

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"
)

// readAt is the helper's "read-at" open: wait for the instant in
// ABA_TEST_AT (Unix ns), read path like any reader, stay a moment (as a
// stealer does, sending what it read), and exit.
func readAt(path string) int {
	at, err := strconv.ParseInt(os.Getenv("ABA_TEST_AT"), 10, 64)
	if err != nil {
		return 2
	}
	time.Sleep(time.Until(time.Unix(0, at)))
	b, err := os.ReadFile(path)
	if err != nil {
		return 1
	}
	os.WriteFile(path+".got", b, 0o644)
	time.Sleep(3 * time.Second)
	return 0
}

// burstReaders is how many programs open baits at the same instant in
// TestManyOpenersAtOnceAreEachPinpointed (issue #149 had 15).
const burstReaders = 12

// burstBound is how long after its open the last of them may be reported.
// (Each is held inside its open while the guards before it let go, a few ms
// each; a busy CI runner is slower than a PC.)
const burstBound = 1500 * time.Millisecond

// Issue #149: fifteen programs reading fifteen different baits at once.
// Every opener was paused inside its own open at the same moment, the guards
// let go together, several woke at once and none was named: all of them were
// left to the event log, and caught seconds later, after most had read and
// exited. Each must be reported, by itself (never another reader), within a
// bound, while it's still running.
func TestManyOpenersAtOnceAreEachPinpointed(t *testing.T) { burstTest(t, nil) }

// burstTest is TestManyOpenersAtOnceAreEachPinpointed, with wave (nil: none)
// deciding how the guards handle the opens.
func burstTest(t *testing.T, wave *Wave) {
	dir := t.TempDir()
	var files []string
	for i := 0; i < burstReaders; i++ {
		f := filepath.Join(dir, fmt.Sprintf("passwords-%02d.txt", i))
		if err := os.WriteFile(f, []byte("email / hunter2\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	type report struct {
		path string
		pids []uint32
		at   time.Time // the open (the oplock break)
		said time.Time // when it was reported
	}
	got := make(chan report, 8*burstReaders)
	w := &Watcher{Self: uint32(os.Getpid()), Logf: t.Logf, Wave: wave,
		OnOpen: func(p string, at time.Time, _ Intent, pids []uint32) {
			got <- report{p, pids, at, time.Now()}
		}}
	w.Sync(files)
	defer w.Stop()
	for deadline := time.Now().Add(10 * time.Second); w.Armed() < burstReaders; {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d guards armed", w.Armed(), burstReaders)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Started one by one, they all open their file at the same instant.
	at := time.Now().Add(2 * time.Second)
	reader := map[string]uint32{} // file -> its reader
	readers := map[uint32]string{}
	var cmds []*exec.Cmd
	defer func() {
		for _, c := range cmds {
			c.Process.Kill()
			c.Wait()
		}
	}()
	for _, f := range files {
		c := exec.Command(os.Args[0], f)
		c.Env = append(os.Environ(), "ABA_TEST_OPEN=read-at", "ABA_TEST_AT="+strconv.FormatInt(at.UnixNano(), 10))
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, c)
		reader[f], readers[uint32(c.Process.Pid)] = uint32(c.Process.Pid), f
	}
	if time.Now().After(at) {
		t.Fatal("starting the readers took longer than the 2 s allowed")
	}

	named := map[string]time.Duration{} // file -> how long after its open its reader was named
	var wrong []string
	timeout := time.After(at.Sub(time.Now()) + 15*time.Second)
	for len(named) < burstReaders {
		var r report
		select {
		case r = <-got:
		case <-timeout:
			goto done
		}
		ours := false
		for _, p := range r.pids {
			ours = ours || readers[p] != ""
		}
		if !ours {
			// (A CI runner's own programs open files in Temp too.)
			t.Logf("%s: reported %v, none of the readers", filepath.Base(r.path), r.pids)
			continue
		}
		if len(r.pids) != 1 || r.pids[0] != reader[r.path] {
			wrong = append(wrong, fmt.Sprintf("%s: reported %v, its reader is %d", filepath.Base(r.path), r.pids, reader[r.path]))
			continue
		}
		named[r.path] = r.said.Sub(r.at)
	}
done:
	var slowest time.Duration
	var order []string
	for f, d := range named {
		order = append(order, fmt.Sprintf("%s %d ms", filepath.Base(f)[10:12], d.Milliseconds()))
		if d > slowest {
			slowest = d
		}
	}
	sort.Strings(order)
	t.Logf("%d of %d readers opening at once named exactly; slowest %d ms after its open (%v)", len(named), burstReaders, slowest.Milliseconds(), order)
	if len(wrong) > 0 {
		t.Fatalf("a reader was blamed for another's open: %v", wrong)
	}
	if len(named) < burstReaders {
		var missed []string
		for _, f := range files {
			if _, ok := named[f]; !ok {
				missed = append(missed, filepath.Base(f))
			}
		}
		t.Fatalf("not named (left to the event log): %v", missed)
	}
	if slowest > burstBound {
		t.Fatalf("the slowest was named %d ms after its open; the bound is %d ms", slowest.Milliseconds(), burstBound.Milliseconds())
	}
}

// The test's burst miss (2026-12-10, one run in three on a slow VM): a guard
// woke more than three ticks after its open, just as another bait's opener
// was paused. Only that one was a candidate; it didn't wake (its own guard
// held it), and this bait's reader went unnamed. Here every guard wakes
// 150 ms late and the second reader opens its bait 150 ms after the first:
// the first guard looks when the second reader has just been paused. Each
// reader must be named for its own bait, and never for the other's.
func TestLateGuardNamesItsOpenerBesideAnotherPaused(t *testing.T) {
	const runs = 5
	for i := 0; i < runs; i++ {
		dir := t.TempDir()
		a, b := filepath.Join(dir, "passwords-a.txt"), filepath.Join(dir, "passwords-b.txt")
		for _, f := range []string{a, b} {
			if err := os.WriteFile(f, []byte("email / hunter2\r\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		type report struct {
			path string
			pids []uint32
		}
		got := make(chan report, 16)
		w := &Watcher{Self: uint32(os.Getpid()), wakeLate: 150 * time.Millisecond, Logf: t.Logf,
			OnOpen: func(p string, _ time.Time, _ Intent, pids []uint32) { got <- report{p, pids} }}
		w.Sync([]string{a, b})
		for deadline := time.Now().Add(10 * time.Second); w.Armed() < 2; {
			if time.Now().After(deadline) {
				w.Stop()
				t.Fatal("guards not armed")
			}
			time.Sleep(20 * time.Millisecond)
		}
		at := time.Now().Add(time.Second)
		reader := map[string]uint32{}
		var cmds []*exec.Cmd
		for j, f := range []string{a, b} {
			c := exec.Command(os.Args[0], f)
			when := at.Add(time.Duration(j) * 150 * time.Millisecond)
			c.Env = append(os.Environ(), "ABA_TEST_OPEN=read-at", "ABA_TEST_AT="+strconv.FormatInt(when.UnixNano(), 10))
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			cmds = append(cmds, c)
			reader[f] = uint32(c.Process.Pid)
		}
		named := map[string]bool{}
		timeout := time.After(time.Until(at) + 10*time.Second)
	wait:
		for len(named) < 2 {
			select {
			case r := <-got:
				for f, pid := range reader {
					if f != r.path && hasPID(r.pids, pid) {
						t.Fatalf("run %d: %s reported %v: the other bait's reader %d", i, filepath.Base(r.path), r.pids, pid)
					}
				}
				if len(r.pids) == 1 && r.pids[0] == reader[r.path] {
					named[r.path] = true
				} else {
					t.Logf("run %d: %s reported %v", i, filepath.Base(r.path), r.pids)
				}
			case <-timeout:
				break wait
			}
		}
		for _, c := range cmds {
			c.Process.Kill()
			c.Wait()
		}
		w.Stop()
		for _, f := range []string{a, b} {
			if !named[f] {
				t.Fatalf("run %d: %s's reader %d not named", i, filepath.Base(f), reader[f])
			}
		}
	}
}
