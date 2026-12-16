package service

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf16"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

const fastDir = `\Device\HarddiskVolume3\Users\bob\AppData\Local\Google\Chrome\User Data\Default`

// fastCreate is a Create event (version 1, 64-bit) of name with disposition.
func fastCreate(pid uint32, disposition uint32, name string) fastEvent {
	var d []byte
	d = binary.LittleEndian.AppendUint64(d, 0xffff1111) // Irp
	d = binary.LittleEndian.AppendUint64(d, 0xffff3333) // FileObject
	d = binary.LittleEndian.AppendUint32(d, 0x4444)     // IssuingThreadId
	d = binary.LittleEndian.AppendUint32(d, disposition<<24|0x60)
	d = binary.LittleEndian.AppendUint32(d, 0x80)
	d = binary.LittleEndian.AppendUint32(d, 7)
	for _, c := range utf16.Encode([]rune(name)) {
		d = binary.LittleEndian.AppendUint16(d, c)
	}
	d = append(d, 0, 0)
	return fastEvent{at: time.Unix(1000, int64(pid)), pid: pid, version: 1, ptr: 8, data: d}
}

// fakeFast is a session that hands over what the test gives it.
type fakeFast struct {
	mu       sync.Mutex
	starts   int
	fail     error
	on       func(fastEvent)
	lost     func()
	ended    func(error)
	stops    atomic.Int32
	lossesEv atomic.Uint32
}

func (k *fakeFast) start(on func(fastEvent), lost func(), ended func(error)) (fastSession, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.starts++
	if k.fail != nil {
		return nil, k.fail
	}
	k.on, k.lost, k.ended = on, lost, ended
	return k, nil
}

func (k *fakeFast) Losses() (uint32, uint32, error) { return k.lossesEv.Load(), 0, nil }
func (k *fakeFast) Stop() error                     { k.stops.Add(1); return nil }

func (k *fakeFast) send(e fastEvent) {
	k.mu.Lock()
	on := k.on
	k.mu.Unlock()
	on(e)
}

type fastLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *fastLog) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *fastLog) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, x := range l.lines {
		if strings.Contains(x, s) {
			n++
		}
	}
	return n
}

func newFast(k *fakeFast, hand func(fastOpen)) (*fastWatch, *fastLog) {
	l := &fastLog{}
	if hand == nil {
		hand = func(fastOpen) {}
	}
	return &fastWatch{start: k.start, hand: hand, logf: l.logf, self: 777}, l
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited for %s", what)
}

// Off (switched off, or no folders): no session at all.
func TestFastWatchOffStartsNothing(t *testing.T) {
	k := &fakeFast{}
	f, _ := newFast(k, nil)
	f.sync(false, []string{fastDir})
	f.sync(true, nil)
	if k.starts != 0 || f.on() {
		t.Fatalf("a session started while off (%d)", k.starts)
	}
	f.sync(true, []string{fastDir})
	if k.starts != 1 || !f.on() {
		t.Fatal("not started when on")
	}
	f.sync(true, []string{fastDir}) // (already running: not again)
	if k.starts != 1 {
		t.Fatalf("started again: %d", k.starts)
	}
	f.sync(false, []string{fastDir})
	if f.on() || k.stops.Load() != 1 {
		t.Fatal("switching off didn't stop the session")
	}
}

// A session that can't start (another tool holds too many, no rights…):
// the Security log feeds the guard as before, it's said once, and it's
// tried again at the next sync.
func TestFastWatchCantStartFallsBack(t *testing.T) {
	k := &fakeFast{fail: errors.New("Access is denied.")}
	f, l := newFast(k, nil)
	for range 3 {
		f.sync(true, []string{fastDir})
	}
	if k.starts != 3 || f.on() {
		t.Fatalf("starts %d, on %v", k.starts, f.on())
	}
	if n := l.count("couldn't start (Access is denied.); the Security log tells the guard"); n != 1 {
		t.Fatalf("said %d times: %q", n, l.lines)
	}
	k.fail = nil
	f.sync(true, []string{fastDir})
	if !f.on() || l.count("fast real-data watch: on") != 1 {
		t.Fatalf("not started once it could: %q", l.lines)
	}
}

// Only reads of files right in a watched folder, by a program (not the
// kernel, not ABA), reach the guard; the rest end at the folder check.
func TestFastWatchHandsOnlyReadsInWatchedFolders(t *testing.T) {
	k := &fakeFast{}
	var mu sync.Mutex
	var got []fastOpen
	f, _ := newFast(k, func(o fastOpen) { mu.Lock(); got = append(got, o); mu.Unlock() })
	f.sync(true, []string{strings.ToLower(fastDir)})
	defer f.stop()

	k.send(fastCreate(1001, 1, fastDir+`\Login Data`))                      // read: yes
	k.send(fastCreate(1002, 1, strings.ToUpper(fastDir)+`\COOKIES`))        // case: yes
	k.send(fastCreate(1003, 1, fastDir+`\Network\Cookies`))                 // a sub folder: no
	k.send(fastCreate(1004, 1, `\Device\HarddiskVolume3\Windows\a.dll`))    // elsewhere: no
	k.send(fastCreate(1005, 2, fastDir+`\Login Data-journal`))              // made new: no
	k.send(fastCreate(1006, 5, fastDir+`\Web Data`))                        // overwritten: no
	k.send(fastCreate(4, 1, fastDir+`\History`))                            // the kernel: no
	k.send(fastCreate(777, 1, fastDir+`\History`))                          // ABA: no
	k.send(fastCreate(1009, 3, fastDir+`\Local State`))                     // open-if: yes
	k.send(fastEvent{pid: 1010, version: 1, ptr: 8, data: []byte{1, 2, 3}}) // broken: no

	waitFor(t, "three reads", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 3 })
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 || got[0].pid != 1001 || got[1].pid != 1002 || got[2].pid != 1009 {
		t.Fatalf("handed %+v", got)
	}
	if got[0].nt != fastDir+`\Login Data` || !got[0].at.Equal(time.Unix(1000, 1001)) {
		t.Fatalf("path or time lost: %+v", got[0])
	}
	if f.opens.Load() != 10 || f.matched.Load() != 3 {
		t.Fatalf("counts: opens %d matched %d", f.opens.Load(), f.matched.Load())
	}
}

// A guard that's slow (busy) never holds the session's thread: what
// doesn't fit is counted as dropped and left to the Security log.
func TestFastWatchNeverBlocksTheSession(t *testing.T) {
	k := &fakeFast{}
	release := make(chan struct{})
	f, _ := newFast(k, func(fastOpen) { <-release })
	f.sync(true, []string{fastDir})
	defer func() { close(release); f.stop() }()
	done := make(chan struct{})
	go func() {
		for range 2000 {
			k.send(fastCreate(1001, 1, fastDir+`\Login Data`))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the session's thread was held")
	}
	if f.dropped.Load() == 0 {
		t.Fatal("nothing counted as dropped")
	}
}

// Windows dropping events is said (not every time), and the counts with it.
func TestFastWatchLostEventsAreSaid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := &fakeFast{}
		f, l := newFast(k, nil)
		f.sync(true, []string{fastDir})
		synctest.Wait()
		k.lossesEv.Store(12)
		k.lost()
		time.Sleep(fastLossEvery)
		synctest.Wait()
		if l.count("Windows dropped some of its reports (12 events") != 1 {
			t.Fatalf("first loss: %q", l.lines)
		}
		k.lossesEv.Store(30)
		time.Sleep(2 * fastLossEvery)
		synctest.Wait()
		if n := l.count("Windows dropped some of its reports"); n != 1 {
			t.Fatalf("said %d times within a minute", n)
		}
		f.stop()
		if l.count("Windows dropped 30 events") != 1 || f.lost.Load() != 1 {
			t.Fatalf("counts at the stop: %q", l.lines)
		}
	})
}

// A session Windows ends by itself (another tool stopped it by name…):
// the Security log alone again, and started anew at the next sync.
func TestFastWatchEndedByWindowsStartsAgain(t *testing.T) {
	k := &fakeFast{}
	f, l := newFast(k, nil)
	f.sync(true, []string{fastDir})
	k.ended(errors.New("the session ended"))
	waitFor(t, "the end noticed", func() bool { return !f.on() })
	if l.count("stopped by Windows (the session ended)") != 1 {
		t.Fatalf("%q", l.lines)
	}
	f.sync(true, []string{fastDir})
	if !f.on() || k.starts != 2 {
		t.Fatal("not started again")
	}
	old := k.ended
	f.sync(false, nil)
	old(errors.New("late")) // (the stopped session's reader ending: nothing)
	f.sync(true, []string{fastDir})
	time.Sleep(20 * time.Millisecond)
	if !f.on() || l.count("late") != 0 {
		t.Fatalf("an old session's end stopped the new one: %q", l.lines)
	}
	f.stop()
}

// The switch: on unless switched off (the owner's decision, 2026-12-10),
// and never without "Protect my real data". A config from before (the old
// hidden switch set or not, or nothing at all) is on after the update.
func TestFastWanted(t *testing.T) {
	c := &config.Config{}
	if !fastWanted(c) || fastWanted(nil) {
		t.Fatal("not on by default")
	}
	c.NoFastRealWatch = true
	if fastWanted(c) {
		t.Fatal("on with the switch off")
	}
	c.NoFastRealWatch = false
	c.SetRealDataLevel(config.RealDataOff)
	if fastWanted(c) {
		t.Fatal("on with Protect my real data off")
	}
	for _, old := range []string{`{}`, `{"fastRealWatch": true}`, `{"fastRealWatch": false, "realDataGuard": true}`} {
		var c config.Config
		if err := json.Unmarshal([]byte(old), &c); err != nil {
			t.Fatal(err)
		}
		if !fastWanted(&c) {
			t.Errorf("a config from before the update (%s) has it off", old)
		}
	}
	var off config.Config
	json.Unmarshal([]byte(`{"noFastRealWatch": true}`), &off)
	if fastWanted(&off) {
		t.Error("switched off in config.json, and on")
	}
	b, _ := json.Marshal(&config.Config{})
	if strings.Contains(string(b), "astRealWatch") {
		t.Errorf("a new config writes the switch: %s", b)
	}
}

// A PC opening files faster than fastBusyRate for fastBusyFor pauses the
// fast watch (said in the log and in Upkeep), not started again until the
// pause is over; then the next sync starts it.
func TestFastWatchPausesOnABusyPC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := &fakeFast{}
		f, l := newFast(k, nil)
		var notices atomic.Int32
		f.onBusy = func() {
			if f.on() {
				t.Error("notice arrived before pause")
			}
			notices.Add(1)
		}
		f.sync(true, []string{fastDir})
		defer f.stop()
		synctest.Wait()
		time.Sleep(fastBusyFor)
		synctest.Wait()
		if !f.on() {
			t.Fatalf("paused on a quiet PC: %q", l.lines)
		}
		for elapsed := time.Duration(0); elapsed < fastBusyFor; elapsed += fastLossEvery {
			f.opens.Add(uint64(2 * fastBusyRate * fastLossEvery.Seconds()))
			time.Sleep(fastLossEvery)
			synctest.Wait()
		}
		if st, _ := f.state(time.Now()); st != "paused" || notices.Load() != 1 || l.count("off (paused for "+fastBusyPause.String()) != 1 {
			t.Fatalf("state %q, notices %d, said %q", st, notices.Load(), l.lines)
		}
		f.sync(true, []string{fastDir})
		if f.on() || k.starts != 1 {
			t.Fatal("started again during the pause")
		}
		time.Sleep(fastBusyPause)
		if h := fastHealthLine(false, "", func() (string, string) { return f.state(time.Now()) }); h.OK {
			t.Fatalf("reported recovery before retry: %+v", h)
		}
		f.sync(true, []string{fastDir})
		if !f.on() || k.starts != 2 {
			t.Fatalf("not started again after the pause (%d starts)", k.starts)
		}
	})
}

// Upkeep's line about the fast watch: what it is now, and what ABA does
// instead when it isn't on; never nothing while it's wanted.
func TestFastWatchUpkeepLine(t *testing.T) {
	k := &fakeFast{fail: &fastStartError{plain: fastPlainFull, err: errors.New("Insufficient system resources exist to complete the requested service.")}}
	f, _ := newFast(k, nil)
	state := func() (string, string) { return f.state(time.Now()) }
	f.sync(true, []string{fastDir})
	h := fastHealthLine(false, "in ABA: Settings > Protection", state)
	if h.OK || h.Key != "fast-watch" || !strings.HasPrefix(h.Detail, "couldn't start: every event-tracing session Windows has room for is taken by other tools. ABA hears reads of your real data through the Security log instead") {
		t.Errorf("couldn't start: %+v", h)
	}
	k.fail = errors.New("something else")
	f.sync(true, []string{fastDir})
	if h := fastHealthLine(false, "", state); !strings.HasPrefix(h.Detail, "couldn't start: Windows refused to start it.") {
		t.Errorf("an error with no plain words: %+v", h)
	}
	k.fail = nil
	f.sync(true, []string{fastDir})
	if h := fastHealthLine(false, "", state); !h.OK || !strings.HasPrefix(h.Detail, "on: ") {
		t.Errorf("on: %+v", h)
	}
	if h := fastHealthLine(true, "in ABA: Settings > Protection", state); !h.OK || !strings.Contains(h.Detail, "off (turn it on in ABA: Settings > Protection)") {
		t.Errorf("switched off: %+v", h)
	}
	f.mu.Lock()
	f.paused = time.Now().Add(time.Minute)
	f.stopLocked("paused")
	f.mu.Unlock()
	if h := fastHealthLine(false, "", state); !h.OK || !strings.HasPrefix(h.Detail, "paused for a few minutes: ") {
		t.Errorf("paused: %+v", h)
	}
}

// The cross-check of the fast watch's reads: confirmed when the Security
// log reports them too, said when it never does.
func TestFastWatchConfirmsReadsWithTheSecurityLog(t *testing.T) {
	k := &fakeFast{}
	f, l := newFast(k, nil)
	t0 := time.Now()
	f.heardFirst(10, "chrome", `C:\x\chrome.exe`, `C:\u\Login Data`, t0)
	f.heardFirst(11, "edge", `C:\x\stat.exe`, `C:\u\Edge\Login Data`, t0)
	f.logHeard(10, "chrome")
	f.logHeard(10, "chrome") // (again: nothing more)
	f.logHeard(12, "edge")   // (not one it heard)
	f.unconfirmedBy(t0.Add(fastConfirmIn - time.Second))
	if f.confirmed.Load() != 1 || f.unconfirmed.Load() != 0 {
		t.Fatalf("confirmed %d unconfirmed %d", f.confirmed.Load(), f.unconfirmed.Load())
	}
	f.unconfirmedBy(t0.Add(fastConfirmIn))
	if f.unconfirmed.Load() != 1 || l.count(`C:\x\stat.exe opened C:\u\Edge\Login Data`) != 1 {
		t.Fatalf("not said: %q", l.lines)
	}
	f.unconfirmedBy(t0.Add(2 * fastConfirmIn))
	if f.unconfirmed.Load() != 1 {
		t.Fatal("said twice")
	}
}

func TestFastWatchRetryHealthAndLateEvents(t *testing.T) {
	k := &fakeFast{}
	got := make(chan fastOpen, 4)
	f, _ := newFast(k, func(o fastOpen) { got <- o })
	defer f.stop()
	line := func() config.HealthItem {
		return fastHealthLine(false, "", func() (string, string) { return f.state(time.Now()) })
	}
	if h := line(); strings.HasPrefix(h.Detail, "on:") {
		t.Errorf("no first sync yet: %+v", h)
	}
	f.sync(true, nil)
	if h := line(); !h.OK || strings.HasPrefix(h.Detail, "on:") {
		t.Errorf("no folders: %+v", h)
	}
	f.sync(true, []string{fastDir})
	late, lost := k.on, k.lost
	f.ended(f.gen, errors.New("finished"))
	f.ended(f.gen, errors.New("duplicate"))
	if h := line(); h.OK || !strings.Contains(h.Detail, "stopped") {
		t.Errorf("unexpected end: %+v", h)
	}
	f.sync(true, []string{fastDir})
	if h := line(); !h.OK || !strings.HasPrefix(h.Detail, "on:") {
		t.Fatalf("retry: %+v", h)
	}
	late(fastCreate(101, 1, fastDir+`\notes.txt`))
	lost()
	k.send(fastCreate(102, 1, fastDir+`\notes.txt`))
	select {
	case o := <-got:
		if o.pid != 102 || f.lost.Load() != 0 {
			t.Errorf("previous session's event reached the new one: %+v losses %d", o, f.lost.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("new session didn't deliver")
	}
	f.stop()
	f.sync(true, []string{fastDir})
	if f.on() || k.starts != 2 {
		t.Error("late sync restarted the watch after service shutdown")
	}
}
