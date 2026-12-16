//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// Security review 2026-12-14, U02 (round 2): a bait read or tampered with
// while its event was dropped is still noticed through the file's own
// times, on the real file system (APFS on a Mac, ext4/overlay with relatime
// on Linux); one the watch saw and ABA's own work are not, and each is
// noticed once. Nothing is stamped on a bait that wasn't read.
func newTripFiles(t *testing.T, names ...string) (*atimeTrip, []string, *[]atimeHit) {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for _, n := range names {
		f := filepath.Join(dir, n)
		if err := os.WriteFile(f, []byte("fake secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		// As planted (baits.ageFile): last opened before its last change.
		// (On macOS a last change set before its creation moves the
		// creation back: created five days ago.)
		old := time.Now().Add(-48 * time.Hour)
		os.Chtimes(f, old.Add(-5*24*time.Hour), old.Add(-5*24*time.Hour))
		os.Chtimes(f, old.Add(-3*time.Hour), old)
		files = append(files, f)
	}
	var reported []atimeHit
	tr := &atimeTrip{report: func(h []atimeHit) { reported = append(reported, h...) }}
	tr.arm(files)
	return tr, files, &reported
}

func readFile(t *testing.T, f string) {
	t.Helper()
	if b, err := os.ReadFile(f); err != nil || len(b) == 0 {
		t.Fatal(err)
	}
}

// recordsReads skips where the file system keeps no last-read times.
func recordsReads(t *testing.T, f string) {
	t.Helper()
	if a, m, _ := fileTimes(f); !a.After(m) {
		t.Skipf("this file system doesn't record reads in last-read times (noatime): %v", a)
	}
}

func TestAtimeTripLeavesNoMark(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data", "wallet.dat")
	before := map[string]fileStamp{}
	for _, f := range files {
		before[f], _ = fileStamps(f)
	}
	tr.check()
	done := tr.ownLook()
	done()
	tr.arm(files)
	tr.check()
	for _, f := range files {
		if now, _ := fileStamps(f); now != before[f] {
			t.Fatalf("%s: ABA changed an unread bait's times: %+v -> %+v", f, before[f], now)
		}
	}
}

func TestAtimeTripNoticesAnUnseenRead(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data", "seen.txt")
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("nothing read yet: %+v", h)
	}
	readFile(t, files[0]) // unseen
	readFile(t, files[1])
	tr.saw(files[1], time.Now(), 0) // the watch saw it
	hits := tr.check()
	recordsReads(t, files[0])
	if len(hits) != 1 || hits[0].Path != files[0] || hits[0].Changed {
		t.Fatalf("hits %+v, want only %s", hits, files[0])
	}
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("noticed twice: %+v", h)
	}
}

// The re-checker's case 1: a read, then a health check (ABA's own look)
// before the tripwire looked: the read is reported, not wiped.
func TestAtimeTripReadThenHealthCheck(t *testing.T) {
	tr, files, reported := newTripFiles(t, "wallet.dat")
	readFile(t, files[0])
	done := tr.ownLook() // the health check begins
	done()
	recordsReads(t, files[0])
	if len(*reported) != 1 || (*reported)[0].Path != files[0] {
		t.Fatalf("the health check wiped it: %+v", *reported)
	}
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("again after: %+v", h)
	}
}

// The re-checker's case 2: a read, then the times put back as they were:
// the status-change time, which no program can set, gives it away; a seen
// open doesn't explain it.
func TestAtimeTripTimesRestored(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data")
	a, m, _ := fileTimes(files[0])
	readFile(t, files[0])
	time.Sleep(20 * time.Millisecond)
	if err := os.Chtimes(files[0], a, m); err != nil {
		t.Fatal(err)
	}
	tr.saw(files[0], time.Now(), 0) // (a vouched program opens it after)
	h := tr.check()
	if len(h) != 1 || !h[0].Changed {
		t.Fatalf("times put back: %+v", h)
	}
}

// The re-checker's case 3: a copy made without reading the bait. A second
// name (hard link) changes its status time: noticed. (A clone on APFS
// changes neither of its times: only the watch's clone event shows it, and
// that one can be dropped in a flood. On Linux a clone opens the bait,
// which the watch's own marks on the baits see: see fanwatch.)
func TestAtimeTripSecondName(t *testing.T) {
	tr, files, _ := newTripFiles(t, "wallet.dat")
	time.Sleep(20 * time.Millisecond)
	if err := os.Link(files[0], files[0]+".copy"); err != nil {
		t.Skip("no hard links here:", err)
	}
	h := tr.check()
	if len(h) != 1 || !h[0].Changed {
		t.Fatalf("a second name: %+v", h)
	}
}

// Round 4: a read bait is made sensitive again a few seconds to two
// minutes later (a check is asked for then), by a write-touch: last
// written now, last read a little before, never before it came to be, and
// ABA's record of its last write follows. Then the next read is noticed
// again. Each bait gets its own times.
func TestAtimeTripRearmsByWriteTouch(t *testing.T) {
	tr, files, _ := newTripFiles(t, "a", "b")
	var asked []time.Duration
	tr.later = func(d time.Duration) { asked = append(asked, d) }
	touched := map[string]time.Time{}
	tr.touched = func(f string, w time.Time) { touched[f] = w }
	for _, f := range files {
		readFile(t, f)
	}
	tr.check()
	recordsReads(t, files[0])
	st0, _ := fileStamps(files[0])
	tr.check() // not yet due: nothing done to it
	if st, _ := fileStamps(files[0]); st != st0 {
		t.Fatalf("re-armed at once: %+v", st)
	}
	if !slices.ContainsFunc(asked, func(d time.Duration) bool { return d >= rearmMin && d <= rearmMax+time.Second }) {
		t.Fatalf("checks asked for: %v", asked)
	}
	for _, f := range files { // (due now)
		b := tr.base[f]
		b.rearmAt = time.Now().Add(-time.Second)
		tr.base[f] = b
	}
	tr.check()
	var atimes []time.Time
	for _, f := range files {
		st, _ := fileStamps(f)
		if spent(st) {
			t.Fatalf("%s not re-armed: %+v", f, st)
		}
		if time.Since(st.mtime) > time.Minute || !st.ctime.Equal(st.mtime) && st.ctime.Sub(st.mtime) > time.Second {
			t.Fatalf("%s: not a write-touch (written now, changed then): %+v", f, st)
		}
		if !touched[f].Equal(st.mtime) {
			t.Fatalf("%s: ABA's record not told: %v vs %v", f, touched[f], st.mtime)
		}
		atimes = append(atimes, st.atime)
	}
	if atimes[0].Equal(atimes[1]) {
		t.Fatalf("two baits re-armed to the same last-read time: %v", atimes[0])
	}
	time.Sleep(20 * time.Millisecond)
	readFile(t, files[1])
	if h := tr.check(); len(h) != 1 || h[0].Path != files[1] {
		t.Fatalf("after re-arming, a read: %+v", h)
	}
}

// Round 4: when the watch goes partly blind, every bait that no longer
// records a read is made sensitive again (after what's on it is judged),
// at once (round 6): the harmless
// seen open that puts a bait to sleep, then a flood and a read, is caught
// (the re-checker's TestSpentThenUnseen).
func TestSpentThenUnseen(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data")
	readFile(t, files[0])
	tr.saw(files[0], time.Now(), 0) // a seen, harmless open
	tr.check()
	recordsReads(t, files[0])
	if h := tr.rearmSpent(); len(h) != 0 { // the flood begins
		t.Fatalf("at the spell's start: %+v", h)
	}
	time.Sleep(20 * time.Millisecond)
	readFile(t, files[0]) // the unseen read
	if h := tr.check(); len(h) != 1 || h[0].Path != files[0] {
		t.Fatalf("an unseen read after a seen one: %+v", h)
	}
}

// The health line: while it lasts, not OK; after, counted for a day.
func TestDegradedLogWords(t *testing.T) {
	var d degradedLog
	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.Local)
	if w, bad := d.words(t0, "partly blind"); w != "" || bad {
		t.Fatalf("nothing yet: %q %v", w, bad)
	}
	d.begin(t0, "macOS dropped file events", "flood (pid 66)")
	if w, bad := d.words(t0.Add(time.Second), "partly blind"); !bad || w != "partly blind since 10:00:00: macOS dropped file events; the busiest program then: flood (pid 66)" {
		t.Fatalf("during: %q %v", w, bad)
	}
	d.end(t0.Add(3 * time.Minute))
	if w, bad := d.words(t0.Add(time.Hour), "partly blind"); bad || w != "partly blind 1 time(s) in the last day, 3m0s in all, the last at Dec 14 10:00 (the busiest program then: flood (pid 66))" {
		t.Fatalf("after: %q %v", w, bad)
	}
	if w, _ := d.words(t0.Add(25*time.Hour), "partly blind"); w != "" {
		t.Fatalf("a day later: %q", w)
	}
}

// Round 3 (the re-checker's throwaway tests, kept): a read while ABA's own
// health check is under way is judged when it ends, not absorbed.
func TestReadDuringOwnLook(t *testing.T) {
	tr, files, reported := newTripFiles(t, "Login Data")
	done := tr.ownLook()
	readFile(t, files[0])
	done()
	recordsReads(t, files[0])
	got := append(*reported, tr.check()...)
	if len(got) != 1 || got[0].Path != files[0] {
		t.Fatalf("a read during ABA's own look: %+v", got)
	}
}

// An unseen read, then a seen open of the same bait: outside a blind spell
// the seen open explains the read (no hit); while the watch is partly
// blind it doesn't rule out a read before it, so it's a hit marked Seen.
func TestUnseenThenSeen(t *testing.T) {
	for _, strict := range []bool{false, true} {
		tr, files, _ := newTripFiles(t, "Login Data")
		tr.setStrict(strict)
		readFile(t, files[0])
		tr.saw(files[0], time.Now(), 0)
		h := tr.check()
		recordsReads(t, files[0])
		if !strict && len(h) != 0 {
			t.Fatalf("watch whole: %+v", h)
		}
		if strict && (len(h) != 1 || !h[0].Seen) {
			t.Fatalf("partly blind: %+v", h)
		}
	}
}

// The watch lags in a flood: a read found before the watch has got to its
// moment waits; the seen open arriving late explains it (no false alarm).
// One the watch never accounts for is a hit once the watch is past it, or
// after caughtUpWait at the latest.
func TestReadWaitsForTheWatch(t *testing.T) {
	tr, files, _ := newTripFiles(t, "a", "b")
	clock := time.Now()
	tr.now = func() time.Time { return clock }
	processed := clock.Add(-10 * time.Second)
	tr.processedTo = func() time.Time { return processed }
	readFile(t, files[0]) // a trusted reader, its event still on its way
	readFile(t, files[1]) // a read the watch never sees
	recordsReads(t, files[0])
	if h := tr.check(); len(h) != 0 {
		t.Fatalf("judged before the watch caught up: %+v", h)
	}
	tr.saw(files[0], clock, 0) // its event arrives
	processed = clock.Add(2 * time.Second)
	h := tr.check()
	if len(h) != 1 || h[0].Path != files[1] {
		t.Fatalf("after the watch caught up: %+v", h)
	}
	// Stuck watch: judged after caughtUpWait anyway.
	tr2, f2, _ := newTripFiles(t, "c")
	clock2 := time.Now()
	tr2.now = func() time.Time { return clock2 }
	tr2.processedTo = func() time.Time { return clock2.Add(-time.Hour) }
	readFile(t, f2[0])
	if h := tr2.check(); len(h) != 0 {
		t.Fatalf("at once: %+v", h)
	}
	clock2 = clock2.Add(caughtUpWait + time.Second)
	if h := tr2.check(); len(h) != 1 {
		t.Fatalf("after the wait: %+v", h)
	}
}

// After a seen read a bait isn't re-armed in the same moment (round 4:
// a few seconds later at the soonest; see TestSpentThenUnseen for a blind
// spell's start).
func TestSpentAfterSeenRead(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data")
	readFile(t, files[0])
	tr.saw(files[0], time.Now(), 0)
	tr.check()
	recordsReads(t, files[0])
	st0, _ := fileStamps(files[0])
	tr.check()
	if st, _ := fileStamps(files[0]); st != st0 {
		t.Fatalf("made sensitive again at once (a mark): %+v -> %+v", st0, st)
	}
}

// Round 4 (N1, the re-checker's tests kept): ABA's own change of a bait's
// attributes (hide or show, a permission fix), told file by file, is no
// "times were changed" warning, outside or inside a health check; a read
// before it is still judged, and so is a change of another bait.
func TestOwnChangeIsNoTamper(t *testing.T) {
	for _, inLook := range []bool{false, true} {
		tr, files, reported := newTripFiles(t, "Login Data", "other")
		var done func()
		if inLook {
			done = tr.ownLook()
		}
		end := tr.ownChange(files[0])
		if err := os.Chmod(files[0], 0o640); err != nil { // (a change of status, as chflags hidden is)
			t.Fatal(err)
		}
		end()
		time.Sleep(20 * time.Millisecond)
		if err := os.Chmod(files[1], 0o640); err != nil { // not ABA's
			t.Fatal(err)
		}
		if done != nil {
			done()
		}
		got := append(append([]atimeHit(nil), *reported...), tr.check()...)
		if len(got) != 1 || got[0].Path != files[1] || !got[0].Changed {
			t.Fatalf("in a look %v: %+v", inLook, got)
		}
	}
	// A read before ABA's change is still a read.
	tr, files, reported := newTripFiles(t, "wallet.dat")
	readFile(t, files[0])
	end := tr.ownChange(files[0])
	os.Chmod(files[0], 0o640)
	end()
	recordsReads(t, files[0])
	if got := append(*reported, tr.check()...); len(got) != 1 || got[0].Changed {
		t.Fatalf("a read before ABA's change: %+v", got)
	}
}

// Round 4 (N2, the re-checker's TestStrictEndsBeforeDue kept): a read
// found while the watch was partly blind is judged strictly even when it
// comes due after the spell ended; and a read going pending asks for one
// check by the time it's due at the latest.
func TestStrictEndsBeforeDue(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data")
	var asked []time.Duration
	tr.later = func(d time.Duration) { asked = append(asked, d) }
	lag := time.Now().Add(-10 * time.Second)
	tr.processedTo = func() time.Time { return lag }
	tr.setStrict(true)
	readFile(t, files[0])
	h1 := tr.check()
	recordsReads(t, files[0])
	tr.setStrict(false)
	tr.saw(files[0], time.Now(), 0) // a cover open
	lag = time.Now().Add(5 * time.Second)
	h2 := tr.check()
	if len(h1) != 0 || len(h2) != 1 || !h2[0].Seen {
		t.Fatalf("first %+v, later %+v: want one strict (Seen) hit later", h1, h2)
	}
	if !slices.Contains(asked, caughtUpWait+time.Second) {
		t.Fatalf("checks asked for: %v", asked)
	}
}

// Round 5 (the re-checker's TestDeadlockTouchedVsOwnChange): a re-arm's
// write-touch tells ABA's record (touched: the state's lock) with the
// tripwire's lock let go. ABA's own change of a bait (hide or show, a
// bait planted later) holds the state's lock and takes the tripwire's
// (ownChange): told under it, the two waited for each other for good, and
// the watch stopped.
func TestDeadlockTouchedVsOwnChange(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data")
	f := files[0]
	var stateLock sync.Mutex
	in := make(chan struct{})
	var once sync.Once
	tr.touched = func(string, time.Time) {
		once.Do(func() { close(in) })
		stateLock.Lock()
		stateLock.Unlock()
	}
	readFile(t, f)
	recordsReads(t, f)
	tr.saw(f, time.Now(), 0)
	tr.processedTo = func() time.Time { return time.Now().Add(time.Hour) }
	tr.check()
	time.Sleep(1100 * time.Millisecond)
	tr.check()
	tr.mu.Lock()
	b := tr.base[f]
	b.rearmAt = time.Now().Add(-time.Second) // (a re-arm is due)
	tr.base[f] = b
	tr.mu.Unlock()

	stateLock.Lock() // keepHidden, or planting, inside config.UpdateState
	go tr.check()    // a later or blind-spell check: the re-arm, then touched
	select {
	case <-in:
	case <-time.After(5 * time.Second):
		stateLock.Unlock()
		t.Fatal("no re-arm happened")
	}
	done := make(chan struct{})
	go func() { tr.ownChange(f)(); close(done) }() // setHidden or setTimes, under the state lock
	select {
	case <-done:
		stateLock.Unlock()
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: ownChange waits for the tripwire's lock, held by check() waiting for the state lock")
	}
}

// Round 5: a bait ABA re-armed (wrote) lately isn't blamed on a flood when
// a read of it turns up: Spotlight, iCloud or a backup reads a file just
// written (see unseenRead).
func TestRearmedBaitWroteLately(t *testing.T) {
	tr, files, _ := newTripFiles(t, "Login Data")
	f := files[0]
	if tr.wroteLately(f, ownWriteQuiet) {
		t.Fatal("not written by ABA yet")
	}
	readFile(t, f)
	recordsReads(t, f)
	tr.check()
	tr.mu.Lock()
	b := tr.base[f]
	b.rearmAt = time.Now().Add(-time.Second)
	tr.base[f] = b
	tr.mu.Unlock()
	tr.check()
	if !tr.wroteLately(f, ownWriteQuiet) {
		t.Fatal("re-armed, not marked as written by ABA")
	}
	if tr.wroteLately(f, 0) {
		t.Fatal("marked for longer than asked")
	}
}

// Round 6 (the fifth re-check's TestZZSpellStartWindow): at a spell's
// start every spent bait is made sensitive again at once, whatever the
// random draws: a read a second into the flood is caught. Round 5 spread
// them over 10 s, and such a read was missed.
func TestSpellStartRearmsAtOnce(t *testing.T) {
	tr, files, _ := newTripFiles(t, "a", "b", "c", "d")
	for _, f := range files {
		readFile(t, f)
		tr.saw(f, time.Now(), 0)
	}
	tr.check()
	recordsReads(t, files[0])
	// (Late random draws.)
	tr.rnd = func(n int64) int64 { return n * 8 / 10 }
	if h := tr.rearmSpent(); len(h) != 0 { // the flood begins
		t.Fatalf("at the spell's start: %+v", h)
	}
	for _, f := range files {
		if st, _ := fileStamps(f); spent(st) {
			t.Fatalf("%s still spent after the spell's start", f)
		}
	}
	time.Sleep(20 * time.Millisecond)
	readFile(t, files[2]) // an unseen read a moment in
	if h := tr.check(); len(h) != 1 || h[0].Path != files[2] {
		t.Fatalf("a read just after the spell's start: %+v", h)
	}
}

// Round 5 (the re-checker's Q2b): a bait read by a program ABA ignores
// (Spotlight, Quick Look, iCloud, a backup) isn't made sensitive again on
// the short timer: hours later, or at the next blind spell. One read by a
// program ABA judged still is.
func TestQuietReaderNoQuickRearm(t *testing.T) {
	tr, files, _ := newTripFiles(t, "quiet", "judged")
	for _, f := range files {
		readFile(t, f)
		tr.saw(f, time.Now(), 0)
	}
	recordsReads(t, files[0])
	tr.quietRead(files[0]) // the engine: ignored reader
	tr.check()
	now := time.Now()
	if d := tr.base[files[0]].rearmAt.Sub(now); d < quietRearmMin-time.Minute || d > quietRearmMax {
		t.Fatalf("after an ignored reader: re-armed in %v", d)
	}
	if d := tr.base[files[1]].rearmAt.Sub(now); d > rearmMax+time.Second {
		t.Fatalf("after a judged reader: re-armed in %v", d)
	}
	// Told after the check noticed it: put off too.
	tr.mu.Lock()
	b := tr.base[files[1]]
	tr.mu.Unlock()
	tr.quietRead(files[1])
	if d := tr.base[files[1]].rearmAt.Sub(now); d < quietRearmMin-time.Minute || b.rearmAt.Equal(tr.base[files[1]].rearmAt) {
		t.Fatalf("told late: re-armed in %v", d)
	}
	// A blind spell still makes it sensitive again.
	tr.rearmSpent()
	if st, _ := fileStamps(files[0]); spent(st) {
		t.Fatal("still spent at a spell's start")
	}
}
