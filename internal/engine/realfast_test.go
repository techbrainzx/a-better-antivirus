package engine

// "Protect my real data" decides from the reads as they happened, not from
// when the system's report of them came in (F1 of the 2026-12-10 real-malware
// night: Windows' Security log handed a stealer's Chrome read over 1.3 s late,
// and the Edge read 132 ms after it, the guard's own freeze condition, was
// never said at all because a bait had frozen the stealer meanwhile). The
// sequences below are that night's, recorded: Chrome's passwords at t, its
// key up to t+127 ms, Edge's passwords at t+132 ms, a bait at t+271 ms.

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// storeByID is the person's real store id here (skips when there's none).
func storeByID(t *testing.T, id string) baits.Store {
	t.Helper()
	for _, st := range baits.RealStores(realUser(), nil) {
		if st.ID == id && Guarded(st) {
			return st
		}
	}
	t.Skipf("no real %s store on this system", id)
	return baits.Store{}
}

// f1Reads are the night's reads by pid, at t: Chrome's "Login Data", its
// "Local State" (the key) at t+127 ms, Edge's "Login Data" at t+132 ms, each
// heard heardLate after it happened.
func f1Reads(t *testing.T, pid uint32, image string, at time.Time, heardLate time.Duration) []*detect.Access {
	t.Helper()
	chrome, edge := storeByID(t, "chrome-profile"), storeByID(t, "edge-profile")
	read := func(st baits.Store, file string, d time.Duration) *detect.Access {
		oa := readOf(st, pid, image, at.Add(d))
		if file != "" {
			oa.Path = strings.TrimSuffix(oa.Path, "Login Data") + file
		}
		oa.Real.Heard = at.Add(d + heardLate)
		return oa
	}
	return []*detect.Access{
		read(chrome, "", 0),
		read(chrome, "Local State", 127*time.Millisecond),
		read(edge, "", 132*time.Millisecond),
	}
}

func (f *realOps) logged(sub string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, l := range f.logs {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

func suspends(ops *realOps, pid uint32) int {
	ops.mu.Lock()
	defer ops.mu.Unlock()
	n := 0
	for _, p := range ops.suspended {
		if p == pid {
			n++
		}
	}
	return n
}

// The night's sequence, heard 1.3 s late, in order: frozen at Edge (the
// second app), naming both, and the catch says honestly that it had them
// for over a second before the freeze, measured from Edge's read.
func TestF1SecondAppFrozenByTheReadsOwnTimes(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426101
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	start := time.Now().Add(-1300 * time.Millisecond)
	reads := f1Reads(t, pid, img, start, 1300*time.Millisecond)
	for i, oa := range reads {
		e.HandleRealRead(oa)
		if i < 2 && ops.frozen(pid) {
			t.Fatalf("frozen at read %d (Chrome only)", i)
		}
	}
	if !ops.frozen(pid) {
		t.Fatalf("not frozen at Edge, the second app; log %q", ops.logs)
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts", len(as))
	}
	m := as[0].Verdict.RealData
	if m == nil || m.App != "Edge" || len(m.Also) != 1 || m.Also[0].App != "Chrome" {
		t.Fatalf("real data %+v", m)
	}
	edgeAt := start.Add(132 * time.Millisecond)
	if lo := time.Since(edgeAt) - time.Second; m.HadMs < 1100 || time.Duration(m.HadMs)*time.Millisecond > lo+2*time.Second {
		t.Errorf("had for %d ms; want from Edge's read (%s ago)", m.HadMs, time.Since(edgeAt))
	}
	r := as[0].Verdict.Reasons[0]
	if !strings.Contains(r, "It read them first, and had them for 1.") || !strings.Contains(r, "s before the freeze") {
		t.Errorf("reason doesn't say how long it had them: %q", r)
	}
	if l := ops.logged("real data guard: froze"); len(l) != 1 || !strings.Contains(l[0], "heard 1300 ms after it") {
		t.Errorf("freeze line %q", l)
	}
}

// Heard the other way round (Edge's report first, then Chrome's): the same
// freeze, at Chrome's report, and "had it since" is still Edge's read (the
// moment it had two apps), not whichever report came last.
func TestF1OutOfOrderReportsCountAsTheyHappened(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426201
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	start := time.Now().Add(-2 * time.Second)
	reads := f1Reads(t, pid, img, start, 2*time.Second)
	e.HandleRealRead(reads[2]) // Edge
	if ops.frozen(pid) {
		t.Fatal("frozen at one app")
	}
	e.HandleRealRead(reads[0]) // Chrome, read 132 ms before Edge, heard after it
	if !ops.frozen(pid) {
		t.Fatalf("not frozen; log %q", ops.logs)
	}
	m := ops.alerts()[0].Verdict.RealData
	if m == nil || len(m.Also) != 1 || m.Also[0].App != "Edge" || m.App != "Chrome" {
		t.Fatalf("real data %+v", m)
	}
	edgeAt := start.Add(132 * time.Millisecond)
	if got, want := time.Duration(m.HadMs)*time.Millisecond, time.Since(edgeAt); got > want || got < want-time.Second {
		t.Errorf("had for %s; want about %s (from Edge's read)", got, want)
	}
	if l := ops.logged("real data guard: froze"); len(l) != 1 || !strings.Contains(l[0], clock(edgeAt)) {
		t.Errorf("freeze line %q, want Edge's read time %s", l, clock(edgeAt))
	}
}

// Heard at once (Linux's fanotify, macOS's eslogger): frozen at Edge, and
// the catch doesn't talk of how long: a moment.
func TestF1HeardAtOnceSaysNoDelay(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426301
	img := downloaded()
	ops.images[pid] = img
	for _, oa := range f1Reads(t, pid, img, time.Now(), 0) {
		e.HandleRealRead(oa)
	}
	if !ops.frozen(pid) {
		t.Fatal("not frozen")
	}
	a := ops.alerts()[0]
	if m := a.Verdict.RealData; m.HadMs >= realLate.Milliseconds() {
		t.Errorf("had for %d ms right after the read", m.HadMs)
	}
	if r := a.Verdict.Reasons[0]; strings.Contains(r, "had them for") {
		t.Errorf("reason says a delay: %q", r)
	}
}

// The first app's clear-cut verdict is kept: the second app's read is
// decided without another look at the program (one judging, not two).
func TestF1SecondAppDecidedWithoutJudgingAgain(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426401
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	reads := f1Reads(t, pid, img, time.Now(), 0)
	e.HandleRealRead(reads[0])
	e.mu.Lock()
	armed := e.realArmed
	e.mu.Unlock()
	if len(armed) != 1 {
		t.Fatalf("armed %v", armed)
	}
	e.HandleRealRead(reads[2])
	if !ops.frozen(pid) {
		t.Fatal("not frozen")
	}
}

// The night itself: Chrome and Edge read, then a bait, and the bait froze it
// (the instant path) before the late reports of the real reads came in.
// Both reads are still said, each naming its app, as already frozen; no
// second alert, no second freeze, and never "the first app's data it read".
func TestF1SecondAppNeverDroppedWhenABaitFrozeItFirst(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426501
	img := downloaded()
	ops.images[pid] = img
	start := time.Now().Add(-1300 * time.Millisecond)
	baitAt := start.Add(271 * time.Millisecond)
	// The bait's catch, as the instant path leaves it: claimed, frozen, an
	// alert on record that froze it.
	ops.SuspendTree(pid)
	e.claim(pid)
	a := &alerts.Alert{ID: "bait-catch", Time: baitAt.Add(99 * time.Millisecond), Kind: alerts.KindRead, Tier: config.TierCritical,
		Baits:   []alerts.BaitHit{{ID: "brave-profile", Name: "Brave browser profile", Access: "read", Time: baitAt}},
		Actions: []alerts.ActionResult{{Action: config.ActionFreeze, OK: true, Time: baitAt.Add(99 * time.Millisecond)}}}
	e.mu.Lock()
	e.incidents[pid] = &incident{alert: a, createTime: ops.CreateTime(pid), last: a.Time}
	e.mu.Unlock()
	ops.state.Frozen = append(ops.state.Frozen, config.FrozenProcess{PID: pid, CreateTime: ops.CreateTime(pid), AlertID: a.ID})

	for _, oa := range f1Reads(t, pid, img, start, 1300*time.Millisecond) {
		e.HandleRealRead(oa)
	}
	if n := suspends(ops, pid); n != 1 {
		t.Errorf("suspended %d times", n)
	}
	if len(ops.alerts()) != 0 {
		t.Errorf("another alert: %s", alertWords(ops.alerts()))
	}
	said := ops.logged("already frozen")
	var chrome, edge bool
	for _, l := range said {
		chrome = chrome || strings.Contains(l, "(your Chrome")
		edge = edge || strings.Contains(l, "(your Edge")
		if !strings.Contains(l, `caught at "Brave browser profile"`) || !strings.Contains(l, "ms before that") {
			t.Errorf("line doesn't say what caught it and when: %q", l)
		}
	}
	if !chrome || !edge {
		t.Errorf("not every app said: %q (all: %q)", said, ops.logs)
	}
	if l := ops.logged("the first app's data"); len(l) != 0 {
		t.Errorf("a frozen program's read told as a first app: %q", l)
	}
}

// Resumed by you after a bait catch ("It's mine" / let go): a NEW read is
// judged again like any other (here, it's the first app: only noted).
func TestRealReadAfterYouLetItGoIsJudgedAgain(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426601
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	at := time.Now().Add(-time.Minute)
	a := &alerts.Alert{ID: "let-go", Time: at, Kind: alerts.KindRead, Tier: config.TierCritical,
		Actions: []alerts.ActionResult{{Action: config.ActionFreeze, OK: true, Time: at}}}
	e.mu.Lock()
	e.incidents[pid] = &incident{alert: a, createTime: ops.CreateTime(pid), last: at}
	e.mu.Unlock()
	// (Not in the frozen list: you let it go.)
	e.HandleRealRead(f1Reads(t, pid, img, time.Now(), 0)[0])
	if l := ops.logged("already frozen"); len(l) != 0 {
		t.Errorf("a let-go program's new read told as already frozen: %q", l)
	}
	if l := ops.logged("the first app's data"); len(l) != 1 {
		t.Errorf("not judged: %q", ops.logs)
	}
}

// m1Apps are up to n different apps' real stores here (one store each): a
// stealer going through them. A chat app's login comes last: read first it
// is frozen on its own (tokenStore, test 2026-12-14), and this is about the
// second app's rule.
func m1Apps(t *testing.T, n int) []baits.Store {
	t.Helper()
	seen := map[string]bool{}
	var out []baits.Store
	for _, kind := range []string{baits.StoreWallet, baits.StoreBrowser, baits.StoreKeys, baits.StoreSession} {
		for _, st := range realStores(t, kind) {
			if a := strings.ToLower(realApp(st.Name)); !seen[a] && len(out) < n {
				seen[a] = true
				out = append(out, st)
			}
		}
	}
	if len(out) < 2 {
		t.Skip("fewer than two apps' stores here")
	}
	return out
}

// M1 of the 2026-12-10 night (row 0453): an unsigned stealer read EIGHT
// apps' secrets within a second (Telegram, Discord, Exodus, Electrum,
// Atomic, Edge…). Frozen at the second app, and every app after it is
// still said in the guard's lines, by name, as already frozen, and is in
// the one alert. Here from a
// download folder (every system); m1Installed below is the night's own
// case, an unsigned copy in an installed-software folder.
func TestM1EightAppsInOneSecondFrozenAtTheSecond(t *testing.T) {
	m1Run(t, downloaded())
}

func m1Run(t *testing.T, img string) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426701
	ops.images[pid] = img
	allowToday(e, img)
	apps := m1Apps(t, 8)
	start := time.Now().Add(-1300 * time.Millisecond)
	step := time.Second / time.Duration(len(apps))
	for i, st := range apps {
		oa := readOf(st, pid, img, start.Add(time.Duration(i)*step))
		oa.Real.Heard = time.Now()
		e.HandleRealRead(oa)
		if i == 0 && ops.frozen(pid) {
			t.Fatal("frozen at the first app")
		}
	}
	if !ops.frozen(pid) {
		t.Fatalf("not frozen after %d apps in 1 s; log %q", len(apps), ops.logs)
	}
	if n := suspends(ops, pid); n != 1 {
		t.Errorf("suspended %d times", n)
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	// (caught at the second; the first before it, and every app heard after
	// the freeze folded into the same alert: one alert per run)
	if m := as[0].Verdict.RealData; m == nil || m.App != realApp(apps[1].Name) || len(m.Also) != len(apps)-1 || m.Also[0].App != realApp(apps[0].Name) {
		t.Errorf("real data %+v", as[0].Verdict.RealData)
	}
	for _, st := range apps[2:] {
		if l := ops.logged("(" + st.Name + ") at "); len(l) != 1 || !strings.Contains(l[0], "already frozen") {
			t.Errorf("%s: %q", st.Name, l)
		}
	}
}

// Windows' fast watch (config fastRealWatch) and the Security log feed the
// guard together: the reads mix, each judged by its own time, and the
// freeze line says which watch told the guard of the read that decided.
func TestFastAndSlowWatchMix(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	const pid = 426401
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	start := time.Now().Add(-150 * time.Millisecond)
	reads := f1Reads(t, pid, img, start, 1300*time.Millisecond)
	reads[0].Real.Via = "the Security log" // Chrome: late, but in first
	reads[0].Real.Heard = start.Add(10 * time.Millisecond)
	reads[2].Real.Via = "fast watch" // Edge: 100 ms after it
	reads[2].Real.Heard = start.Add(232 * time.Millisecond)
	e.HandleRealRead(reads[0])
	e.HandleRealRead(reads[2])
	if !ops.frozen(pid) {
		t.Fatalf("not frozen; log %q", ops.logs)
	}
	if l := ops.logged("real data guard: froze"); len(l) != 1 || !strings.Contains(l[0], "heard 100 ms after it (fast watch)") {
		t.Errorf("freeze line %q", l)
	}
}

// Telegram and Discord from a snap or a flatpak (Linux "stores" with an
// @how ID): their own program is still the owner of their data, never
// judged for reading it.
func TestStoreVariantsKeepTheirApp(t *testing.T) {
	e, _, _ := realLevel(t, config.RealDataStandard)
	for _, id := range []string{"telegram@snap", "discord@flatpak"} {
		ref := e.realRef(&detect.RealStore{ID: id, Kind: baits.StoreSession}, "/x")
		base := e.realRef(&detect.RealStore{ID: baits.AppID(id), Kind: baits.StoreSession}, "/x")
		if len(ref.OwnerExes) == 0 || len(ref.OwnerExes) != len(base.OwnerExes) || ref.OwnerSigner != base.OwnerSigner {
			t.Errorf("%s: owner %v / %q, want the app's %v / %q", id, ref.OwnerExes, ref.OwnerSigner, base.OwnerExes, base.OwnerSigner)
		}
	}
}

// One alert per run (Linux test, rc 60805c20: one node process reading four
// kinds of keys gave 2 critical alerts in one run and 4 in another, all
// for the same pid; the freeze was deduped, the alert wasn't). Four apps'
// real data read by one program, in a burst (all at once) and in a slow
// drip (seconds apart, heard one by one): one alert, one freeze, and every
// app in that alert.
func TestRealReadsOfOneRunAreOneAlert(t *testing.T) {
	for _, drip := range []bool{false, true} {
		name := "burst"
		if drip {
			name = "drip"
		}
		t.Run(name, func(t *testing.T) {
			e, ops, _ := realLevel(t, config.RealDataEvery)
			const pid = 428801
			img := downloaded()
			ops.images[pid] = img
			apps := m1Apps(t, 4)
			start := time.Now().Add(-10 * time.Second)
			var wg sync.WaitGroup
			for i, st := range apps {
				oa := readOf(st, pid, img, start.Add(time.Duration(i)*2*time.Second))
				oa.Real.Heard = time.Now()
				if drip {
					e.HandleRealRead(oa)
					continue
				}
				wg.Add(1)
				go func() { defer wg.Done(); e.HandleRealRead(oa) }()
			}
			wg.Wait()
			as := ops.alerts()
			if len(as) != 1 {
				t.Fatalf("%d alerts: %s", len(as), alertWords(as))
			}
			if n := suspends(ops, pid); n != 1 {
				t.Errorf("suspended %d times", n)
			}
			m := as[0].Verdict.RealData
			if m == nil || 1+len(m.Also) != len(apps) {
				t.Errorf("the alert's apps: %+v (read %d)", m, len(apps))
			}
		})
	}
}

// slowChain is realOps whose look up the reader's chain (after its freeze:
// what started it is frozen with it) takes a while, as on a busy PC.
type slowChain struct {
	*realOps
	frozenAt time.Time
}

func (s *slowChain) SuspendTree(pid uint32) ([]uint32, error) {
	got, err := s.realOps.SuspendTree(pid)
	if s.frozenAt.IsZero() && len(got) > 0 {
		s.frozenAt = time.Now()
	}
	return got, err
}

func (s *slowChain) Ancestors(pid uint32) []procinfo.Ancestor {
	if !s.frozenAt.IsZero() {
		time.Sleep(700 * time.Millisecond)
	}
	return s.realOps.Ancestors(pid)
}

// F2 (test 2026-12-14, owner sample 0518): the guard froze the reader about
// 70 ms after the read, a bait open 97 ms after it found it frozen, and the
// guard's line said "1616 ms after the read": its time was taken after the
// rest of it was frozen. The line, and how long the alert says it had the
// data, are the reader's own freeze; the line says the guard was first.
func TestF2GuardLineTimesTheFreezeNotTheLine(t *testing.T) {
	ops := &slowChain{realOps: newRealOps()}
	e := New(ops, 1)
	cfg := config.Default()
	cfg.User = realUser()
	if !cfg.SetRealDataLevel(config.RealDataStandard) {
		t.Fatal("no standard level")
	}
	e.Configure(cfg, config.NewState())
	const pid = 426901
	img := downloaded()
	ops.images[pid] = img
	start := time.Now().Add(-132 * time.Millisecond) // Edge's read is now
	for _, oa := range f1Reads(t, pid, img, start, 20*time.Millisecond) {
		e.HandleRealRead(oa)
	}
	if !ops.frozen(pid) || ops.frozenAt.IsZero() {
		t.Fatalf("not frozen; log %q", ops.logs)
	}
	l := ops.logged("real data guard: froze")
	if len(l) != 1 {
		t.Fatalf("freeze lines %q", l)
	}
	var ms int
	if _, err := fmt.Sscanf(l[0][strings.Index(l[0], "(pid "):], "(pid 426901) %d ms after the read", &ms); err != nil {
		t.Fatalf("line %q: %v", l[0], err)
	}
	if ms > 400 {
		t.Errorf("line says %d ms; the freeze held within about 100 ms of the read: %q", ms, l[0])
	}
	if !strings.Contains(l[0], "the real data guard froze it first, at "+clock(ops.frozenAt)[:8]) || !strings.Contains(l[0], "this line") {
		t.Errorf("line doesn't say who froze it first and when: %q", l[0])
	}
	m := ops.alerts()[0].Verdict.RealData
	if m == nil || m.HadMs > 400 {
		t.Errorf("had for %+v; want the time to the freeze", m)
	}
	if r := ops.alerts()[0].Verdict.Reasons[0]; strings.Contains(r, "s before the freeze") {
		t.Errorf("reason says it had them long: %q", r)
	}
}
