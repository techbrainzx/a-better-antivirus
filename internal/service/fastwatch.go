package service

// The fast watch on your real data (on unless switched off: config
// noFastRealWatch, the app's switch under "Protect my
// real data"; Windows only: macOS and Linux hear of reads as they happen
// anyway): file opens heard through Windows' event tracing (the Kernel-File provider's Create event, handed over every
// 100 ms) instead of only through the Security log, which tells ABA of them
// 0.3-1.3 s late (docs/test-runs/2026-12-10-realdata-fast.md). It feeds the
// same guard (realRead) and changes nothing about who is judged or how.
//
// The Security log's watch stays as it is: it's the fallback (the fast
// watch couldn't start, or Windows dropped some of its events) and the
// cross-check (each first read says which of the two told the guard of it,
// and how many the fast watch missed is counted). The fast watch has a
// session of its own, so a flood of file opens can never cost the network
// record its events. Off, it costs nothing: no session at all.
//
// Never a silent off: a session that can't start (a policy, every tracing
// session taken by other tools) or that is paused (below) is a line in the
// log and in Upkeep (fastHealth), and the Security log carries on alone.
// A PC opening files faster than fastBusyRate a second for fastBusyFor
// (a build, a full disk scan, a backup) pauses it for fastBusyPause: the
// event callback costs a little for every file opened on the PC, and on
// such a PC that adds up; the Security log's watch costs nothing extra.

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/fastread"
	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

// viaFast is how a read heard by the fast watch is named in the log.
const viaFast = "fast watch"

// fastEvent is one Create event, as the session hands it over (data is
// only valid during the call).
type fastEvent struct {
	at      time.Time
	pid     uint32
	version uint8
	ptr     int
	data    []byte
}

// fastOpen is an open of a file in a watched folder.
type fastOpen struct {
	at  time.Time
	nt  string // the kernel's path
	pid uint32
	via string // through this PC's own share (\\localhost\C$): see loopback
}

// fastSession is the running session (Windows: an etw.Session).
type fastSession interface {
	Losses() (events, buffers uint32, err error)
	Stop() error
}

// fastStarter starts the session: on gets every Create event, lost is told
// when Windows drops some, ended when the session ends by itself (not by
// Stop). nil where there's no fast watch (not Windows).
type fastStarter func(on func(fastEvent), lost func(), ended func(error)) (fastSession, error)

// fastWatch is the fast watch's state (server.fast).
type fastWatch struct {
	mu    sync.Mutex
	start fastStarter
	hand  func(fastOpen) // where an open in a watched folder goes (a goroutine of its own)
	logf  func(string, ...any)
	// logDown: since when the system's log is stopped (zero: it runs),
	// for the lines about reads it never reported (logdown.go). Nil: never.
	logDown func() time.Time
	self    uint32
	running fastSession
	gen     uint64 // which start the running session is (ended)
	done    chan struct{}
	failed  string // why it couldn't start (said once until that changes)
	plain   string // the same in plain words, for Upkeep
	want    bool   // switched on (the last sync)
	wanted  bool   // and with folders to watch
	paused  time.Time
	match   atomic.Pointer[fastread.Matcher]
	closed  bool   // service shutdown is final, even for a sync still in progress
	onEnd   func() // refresh health after an unexpected end

	// Baits with no guard for now (something keeps them open: the
	// indexer, a frozen reader whose handle wouldn't close, the file
	// server): their folders are watched too until the guard is back, and
	// a read of one goes to onBait, judged like an open the guard paused
	// (bait-cover, 2026-12-10). storeDirs: the stores' folders (sync's).
	storeDirs []string
	covered   map[string][]string // a bait's path, lower case -> its folder's kernel forms
	onBusy    func()              // called after releasing mu, only when this session pauses
	onBait    func(path string, o fastOpen)

	// Reads through this PC's own file share (loopback.go): its names and
	// shares, the kernel's form of a file on it, and the opens of files on
	// it lately (any file: a bait's too), for the bait path and the
	// Security log's System reads to ask.
	loop  atomic.Pointer[loopback.Hosts]
	toNT  func(string) string
	lmu   sync.Mutex
	loops []loopOpen

	opens, matched, handed, dropped, lost atomic.Uint64
	lostEv, lostBuf                       uint32
	// The cross-check (realRead): first reads told the guard first by the
	// fast watch, and by the Security log while the fast watch ran.
	firstFast, firstLog atomic.Uint64
	since               time.Time

	// The other half of the cross-check: the Create event has no access
	// mask, so an open that only looks at a file (its size, its dates)
	// reads like a read. A first read the fast watch heard is kept here
	// until the Security log (which audits data reads only) reports it too;
	// one it never reports within fastConfirmIn is said and counted.
	pmu                    sync.Mutex
	pending                map[fastKey]fastHeard
	confirmed, unconfirmed atomic.Uint64
}

type fastKey struct {
	pid   uint32
	store string
}

type fastHeard struct {
	at          time.Time
	image, path string
}

// fastConfirmIn is how long the Security log is given to report a read the
// fast watch heard (it's 0.3-1.3 s late; a busy PC, more).
var fastConfirmIn = time.Minute

// heardFirst notes a first read the fast watch told the guard of.
func (f *fastWatch) heardFirst(pid uint32, store, image, path string, at time.Time) {
	f.pmu.Lock()
	defer f.pmu.Unlock()
	if f.pending == nil {
		f.pending = map[fastKey]fastHeard{}
	}
	if len(f.pending) < 4096 {
		f.pending[fastKey{pid, store}] = fastHeard{at: at, image: image, path: path}
	}
}

// logHeard: the Security log reported a read of store by pid (any of
// them: it's called before the guard's own first-read check).
func (f *fastWatch) logHeard(pid uint32, store string) {
	f.pmu.Lock()
	defer f.pmu.Unlock()
	k := fastKey{pid, store}
	if _, ok := f.pending[k]; ok {
		delete(f.pending, k)
		f.confirmed.Add(1)
	}
}

// unconfirmedBy says and counts the reads the Security log didn't report
// in time (opens that read nothing, or a folder it stopped auditing).
func (f *fastWatch) unconfirmedBy(now time.Time) {
	f.pmu.Lock()
	var late []fastHeard
	for k, h := range f.pending {
		if now.Sub(h.at) >= fastConfirmIn {
			delete(f.pending, k)
			late = append(late, h)
		}
	}
	f.pmu.Unlock()
	for _, h := range late {
		f.unconfirmed.Add(1)
		if f.logDown != nil {
			if since := f.logDown(); !since.IsZero() && !h.at.Before(since.Add(-fastConfirmIn)) {
				// (F3, test 2026-12-14: the log was gone, not the read.)
				f.logf("fast real-data watch: %s opened %s at %s; the Security log couldn't report it: Windows' Event Log was stopped at %s", h.image, h.path, h.at.Local().Format("15:04:05.000"), since.Local().Format("15:04:05"))
				continue
			}
		}
		f.logf("fast real-data watch: %s opened %s at %s and the Security log never reported a read of it (an open that read nothing, or a folder it stopped auditing)", h.image, h.path, h.at.Local().Format("15:04:05.000"))
	}
}

// on reports whether the fast watch is running.
func (f *fastWatch) on() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running != nil
}

// sync runs the fast watch on dirs (the kernel's paths of the real stores'
// folders) when want, and stops it otherwise. A session that can't start
// leaves the Security log's watch alone feeding the guard, and is tried
// again at the next sync (the flight recorder's checks: every few minutes).
func (f *fastWatch) sync(want bool, dirs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.want, f.storeDirs = want, dirs
	f.applyLocked()
}

// applyLocked runs the session on every folder to watch (the stores', and
// those of baits with no guard for now: see cover), or stops it when it's
// switched off or there's nothing to watch (f.mu is held).
func (f *fastWatch) applyLocked() {
	if f.closed {
		return
	}
	all := f.dirsLocked()
	f.wanted = f.want && f.start != nil && len(all) > 0
	if !f.wanted {
		why := "switched off"
		if f.want {
			why = "nothing to watch"
		}
		f.stopLocked(why)
		f.failed, f.plain = "", ""
		return
	}
	f.match.Store(fastread.NewMatcher(all))
	if f.running != nil || time.Now().Before(f.paused) {
		return
	}
	// An old reader may finish after a retry. Its queue and callbacks must
	// never deliver events to the replacement session.
	out := make(chan fastOpen, 512)
	done := make(chan struct{})
	f.gen++
	gen := f.gen
	// (ended runs on a goroutine of its own: the session's reader may end
	// while Stop is called under f.mu.)
	on := func(e fastEvent) {
		select {
		case <-done:
		default:
			f.event(e, out)
		}
	}
	lost := func() {
		select {
		case <-done:
		default:
			f.lost.Add(1)
		}
	}
	sess, err := f.start(on, lost, func(err error) { go f.ended(gen, err) })
	if err != nil {
		close(done)
		if why := err.Error(); why != f.failed {
			f.failed = why
			f.logf("fast real-data watch: couldn't start (%v); the Security log tells the guard of reads as before (0.3-1.3 s late)", err)
		}
		f.plain = fastPlainRefused
		var se *fastStartError
		if errors.As(err, &se) {
			f.plain = se.plain
		}
		return
	}
	f.failed, f.plain = "", ""
	f.running, f.done, f.since = sess, done, time.Now()
	f.lostEv, f.lostBuf = 0, 0
	f.logf("fast real-data watch: on (Windows event tracing, file opens in %d folders; the Security log still checks it)", f.match.Load().Len())
	go f.deliver(out, done)
	go f.watchLosses(sess, done)
}

func (f *fastWatch) stopLocked(why string) {
	if f.running == nil {
		return
	}
	close(f.done)
	if err := f.running.Stop(); err != nil {
		f.logf("fast real-data watch: stopping the session: %v", err)
	}
	f.logf("fast real-data watch: off (%s); %s", why, f.countsLocked())
	f.running, f.done = nil, nil
}

// ended: the session ended by itself (Windows stopped it, or it couldn't be
// read): the Security log alone again, and it's tried again at the next sync.
func (f *fastWatch) ended(gen uint64, err error) {
	f.mu.Lock()
	if f.running == nil || f.gen != gen {
		f.mu.Unlock()
		return // (stopped by ABA, or an older one)
	}
	close(f.done)
	f.running, f.done = nil, nil
	f.logf("fast real-data watch: stopped by Windows (%v); the Security log tells the guard of reads as before; tried again at the next check. %s", err, f.countsLocked())
	refresh := f.onEnd
	f.mu.Unlock()
	if refresh != nil {
		refresh()
	}
}

// dirsLocked is every folder watched: the stores', and those of baits with
// no guard for now (f.mu is held).
func (f *fastWatch) dirsLocked() []string {
	out := slices.Clone(f.storeDirs)
	for _, ds := range f.covered {
		out = append(out, ds...)
	}
	return out
}

// cover has the fast watch watch the bait at path (dirs: its folder's
// kernel forms) while its guard is down (down), or no more (down false).
// It says whether it was covered before, and whether the fast watch runs
// (a bait it can't cover is on the slow path: said by the caller).
func (f *fastWatch) cover(path string, dirs []string, down bool) (was, running bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := strings.ToLower(path)
	_, was = f.covered[k]
	if down {
		if f.covered == nil {
			f.covered = map[string][]string{}
		}
		f.covered[k] = dirs
	} else {
		delete(f.covered, k)
	}
	f.applyLocked()
	return was, f.running != nil
}

// covers reports whether path is a bait the fast watch covers now.
func (f *fastWatch) covers(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.covered[strings.ToLower(path)]
	return ok
}

// state distinguishes an idle watch from one waiting to recover.
func (f *fastWatch) state(now time.Time) (state, plain string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.closed || (!f.want && !f.wanted):
		return "", ""
	case !f.wanted:
		return "idle", ""
	case f.running != nil:
		return "on", ""
	case now.Before(f.paused):
		return "paused", ""
	case f.failed != "":
		return "failed", f.plain
	}
	return "stopped", ""
}

// fastStartError is a session that couldn't start, with why in plain words
// (fastStart says).
type fastStartError struct {
	plain string
	err   error
}

func (e *fastStartError) Error() string { return e.err.Error() }
func (e *fastStartError) Unwrap() error { return e.err }

// Why the fast watch couldn't start, in plain words (Upkeep's line).
const (
	fastPlainPolicy  = "a policy on this PC doesn't let it start"
	fastPlainFull    = "every event-tracing session Windows has room for is taken by other tools"
	fastPlainHeld    = "another program holds its event-tracing session"
	fastPlainRefused = "Windows refused to start it"
)

// stop stops it (the service is stopping).
func (f *fastWatch) stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.stopLocked("the service stopped")
}

// event is called for every Create event on the PC, on the session's own
// thread: the folder check and nothing more, unless it's in one.
func (f *fastWatch) event(e fastEvent, out chan<- fastOpen) {
	f.opens.Add(1)
	name := fastread.CreateName(e.version, e.ptr, e.data)
	p, ok := f.match.Load().Match(name)
	if !ok {
		if e.pid > 4 && e.pid != f.self && fastread.Network(name) {
			f.loopEvent(e, name, out) // (a network path: perhaps this PC's own share)
		}
		return
	}
	if !fastread.Reads(fastread.CreateOptions(e.version, e.ptr, e.data)) || e.pid <= 4 || e.pid == f.self {
		return
	}
	f.matched.Add(1)
	f.send(out, fastOpen{at: e.at, nt: p, pid: e.pid})
}

func (f *fastWatch) send(out chan<- fastOpen, o fastOpen) {
	select {
	case out <- o:
	default:
		f.dropped.Add(1) // (the Security log still has it)
	}
}

func (f *fastWatch) deliver(out <-chan fastOpen, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case o := <-out:
			select {
			case <-done:
				return
			default:
			}
			f.handed.Add(1)
			f.hand(o)
		}
	}
}

// fastLossEvery is how often watchLosses asks.
const fastLossEvery = 5 * time.Second

// A PC opening more than fastBusyRate files a second, for fastBusyFor on
// end, pauses the fast watch for fastBusyPause. (Placeholders until the
// PC's cost numbers are in: an ordinary PC opens a few hundred a second,
// a big build or a full scan tens of thousands.)
const (
	fastBusyRate  = 20000.0
	fastBusyFor   = 30 * time.Second
	fastBusyPause = 10 * time.Minute
)

// watchLosses asks Windows every 5 s whether it dropped events, and says
// so (at most once a minute), with the counts every 10 minutes. It also
// pauses the fast watch on a PC opening files too fast (fastBusyRate).
func (f *fastWatch) watchLosses(sess fastSession, done <-chan struct{}) {
	tick := time.NewTicker(fastLossEvery)
	defer tick.Stop()
	var said, counted time.Time
	var lostSaid uint64
	last, lastAt := f.opens.Load(), time.Now()
	var busySince time.Time
	for {
		select {
		case <-done:
			return
		case now := <-tick.C:
			f.unconfirmedBy(now)
			opens, took := f.opens.Load(), now.Sub(lastAt)
			rate := float64(opens-last) / took.Seconds()
			last, lastAt = opens, now
			switch {
			case rate < fastBusyRate:
				busySince = time.Time{}
			case busySince.IsZero():
				busySince = now.Add(-took)
			case now.Sub(busySince) >= fastBusyFor:
				var notify func()
				f.mu.Lock()
				if f.done == done { // (still this session's)
					notify = f.onBusy
					f.paused = now.Add(fastBusyPause)
					f.stopLocked("paused for " + fastBusyPause.String() + ": this PC has been opening " + itoa(uint64(rate)) + " files a second for " + now.Sub(busySince).Round(time.Second).String() + "; the Security log tells the guard of reads meanwhile (0.3-1.3 s late)")
				}
				f.mu.Unlock()
				if notify != nil {
					notify()
				}
				return
			}
			ev, buf, err := sess.Losses()
			f.mu.Lock()
			select {
			case <-done:
				f.mu.Unlock()
				return
			default:
			}
			grew := err == nil && (ev > f.lostEv || buf > f.lostBuf)
			if grew {
				f.lostEv, f.lostBuf = ev, buf
			}
			n := f.lost.Load()
			if (grew || n > lostSaid) && now.Sub(said) >= time.Minute {
				said, lostSaid = now, n
				f.logf("fast real-data watch: Windows dropped some of its reports (%d events, %d buffers so far); reads in them come from the Security log, as before", ev, buf)
			}
			if now.Sub(counted) >= 10*time.Minute {
				counted = now
				f.logf("fast real-data watch: %s", f.countsLocked())
			}
			f.mu.Unlock()
		}
	}
}

// countsLocked is what it has seen, for the log (f.mu is held).
func (f *fastWatch) countsLocked() string {
	return "opens seen " + itoa(f.opens.Load()) + ", in your stores' folders " + itoa(f.matched.Load()) +
		", handed to the guard " + itoa(f.handed.Load()) + ", dropped (busy) " + itoa(f.dropped.Load()) +
		"; first reads told first by it " + itoa(f.firstFast.Load()) + " (the Security log reported " + itoa(f.confirmed.Load()) +
		" of them too, never " + itoa(f.unconfirmed.Load()) + "), by the Security log " + itoa(f.firstLog.Load()) +
		"; Windows dropped " + itoa(uint64(f.lostEv)) + " events, " + itoa(uint64(f.lostBuf)) + " buffers" +
		" (since " + f.since.Format("15:04:05") + ")"
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// fastWanted reports whether the fast watch should run: not switched off
// (it's on unless switched off), and "Protect my real data" on.
func fastWanted(cfg *config.Config) bool {
	return cfg != nil && !cfg.NoFastRealWatch && cfg.RealDataLevel() != config.RealDataOff
}

// fastHealth is Upkeep's line about the fast watch (Windows; "Protect my
// real data" on): on, switched off, paused on a busy PC, or couldn't start
// and why, each saying what ABA does instead. Never silent.
func (s *server) fastHealth(cfg *config.Config, add func(name string, ok bool, detail string, lasting ...string)) {
	if fastStart == nil || cfg == nil || cfg.RealDataLevel() == config.RealDataOff {
		return
	}
	h := fastHealthLine(cfg.NoFastRealWatch, "Settings > Protection", func() (string, string) { return s.fast.state(time.Now()) })
	add(h.Name, h.OK, h.Detail, h.Key, h.State)
}

// fastHealthLine is fastHealth's line.
func fastHealthLine(off bool, turnOn string, state func() (string, string)) config.HealthItem {
	const name0 = "Fast watch"
	const instead = "ABA hears reads of your real data through the Security log instead, about a second later"
	if off {
		return config.HealthItem{Name: name0, OK: true, Detail: "off (turn it on " + turnOn + "): reads of your real data are heard through the Security log, about a second later"}
	}
	switch st, plain := state(); st {
	case "paused":
		return config.HealthItem{Name: name0, OK: true, Detail: "paused for a few minutes: this " + platform.PC + " is opening files faster than it can follow without slowing it down. " + instead + " meanwhile"}
	case "failed":
		return config.HealthItem{Name: name0, OK: false, Detail: "couldn't start: " + strings.Replace(plain, "this PC", "this "+platform.PC, 1) + ". " + instead + ". It's tried again every few minutes", Key: "fast-watch", State: plain}
	case "idle":
		return config.HealthItem{Name: name0, OK: true, Detail: "no folders to watch yet"}
	case "stopped":
		return config.HealthItem{Name: name0, Detail: "stopped. " + instead + ". ABA will retry at the next check"}
	case "on":
		return config.HealthItem{Name: name0, OK: true, Detail: "on: hears reads of your real data as they happen (the Security log still checks it)"}
	default:
		return config.HealthItem{Name: name0, Detail: "waiting for the first check. " + instead}
	}
}

// fastReadSync starts or stops the fast watch for cfg, on the guarded
// stores' folders (all of them: also one the Security log stopped auditing
// for being too busy). Called with every flight recorder sync.
func (s *server) fastReadSync(cfg *config.Config, stores []baits.Store) {
	s.fast.mu.Lock()
	if s.fast.hand == nil {
		s.fast.start, s.fast.hand, s.fast.logf, s.fast.self = fastStart, s.fastHeard, s.log.Printf, uint32(os.Getpid())
		s.fast.onBait = s.fastBaitRead
		s.fast.onEnd = s.refreshRecorderHealth
		s.fast.onBusy = func() {
			s.refreshRecorderHealth()
			// A backup can cause this too. Report degraded coverage without
			// attributing it to whichever process happened to open the last file.
			if s.once("fast-watch-busy", 30*time.Minute) {
				s.eng.SystemAlert(alerts.KindWatchBusy, config.TierWarn, "Fast watch paused", "A lot of files opened at once. ABA is still checking reads through Windows. Fast watch will retry automatically.", nil)
			}
		}
		s.fast.toNT = fastNT
		s.fast.logDown = func() time.Time { t, _ := s.logDown.get(); return t }
	}
	s.fast.mu.Unlock()
	var dirs []string
	if fastWanted(cfg) && fastNT != nil {
		seen := map[string]bool{}
		for _, st := range stores {
			if !engine.Guarded(st) && engine.DevKind(st) == "" {
				continue // (developer keys too: a burst of them is judged, see the engine's devkeys.go)
			}
			for _, d := range st.Dirs() {
				forms := []string{d}
				if fastSpellings != nil {
					forms = fastSpellings(d) // (opened by 8.3 short names, in any part)
				}
				for _, d := range forms {
					if nt := fastNT(d); nt != "" && !seen[strings.ToLower(nt)] {
						seen[strings.ToLower(nt)] = true
						dirs = append(dirs, nt)
					}
				}
			}
		}
	}
	if fastWanted(cfg) {
		s.fast.loop.Store(loopback.Current()) // (this PC's names and shares, read again at every sync)
	}
	s.fast.sync(fastWanted(cfg), dirs)
}

// fastHeard hands an open the fast watch heard to the guard, as the
// Security log's watch would (and to the flight recorder when the Security
// log isn't auditing that folder).
func (s *server) fastHeard(o fastOpen) {
	path := o.nt
	if fastDOS != nil {
		if p := fastDOS(o.nt); p != "" {
			path = p
		}
	}
	if s.fast.onBait != nil && s.fast.covers(path) {
		s.fast.onBait(path, o) // (a bait with no guard for now)
		return
	}
	st, ok := s.rec.Match(path)
	if !ok {
		return // another file in the folder (a browser's history, its cache index…)
	}
	op := recorder.Open{At: o.at, Path: path, PID: o.pid}
	op.Image, _ = fastImage(o.pid)
	if t, err := procinfo.StartedAt(o.pid); err == nil && !t.After(o.at) {
		op.Start = t
		op.PPID = procinfo.ParentPID(o.pid)
	}
	if o.via != "" {
		s.log.Printf("fast real-data watch: %s (pid %d) opened %s through this PC's own share (%s): the file server reads it for it", op.Image, o.pid, path, o.via)
	}
	since, _ := s.logDown.get()
	logReports := s.recAudited(path) && o.via == "" && since.IsZero()
	if !logReports {
		// (the Security log names the file server, System, for a read
		// through a share: only this open names the program. With Windows'
		// Event Log stopped, this open is the only record of it there is:
		// the report is made from it, F3, test 2026-12-14.)
		s.rec.NoteStore(st.ID, op)
	}
	if logReports && s.ownWebViewOpen(st, op) {
		return
	}
	s.realReadVia(st, op, viaFast)
}

// fastImage names the program of an open (tests: a stand-in).
var fastImage = procinfo.ImagePath

// ownWebViewLook is the engine's rule for the WebView2 of ABA's own app
// (tests: a stand-in).
var ownWebViewLook = (*engine.Engine).OwnWebViewLook

// Check the identity of the WebView2 process and its parent before trusting a read.
func (s *server) ownWebViewOpen(st baits.Store, op recorder.Open) bool {
	img := op.Image[strings.LastIndexAny(op.Image, `\/`)+1:]
	if s.eng == nil || !s.eng.RealGuardOn() || !strings.EqualFold(img, "msedgewebview2.exe") || !ownWebViewLook(s.eng, op.PID) {
		return false
	}
	if s.once("own-webview|"+itoa(uint64(op.PID))+"|"+st.ID, 10*time.Minute) {
		s.log.Printf("fast real-data watch: %s (pid %d) opened %s at %s: the WebView2 of ABA's own app; counted only if the Security log reports a read", op.Image, op.PID, op.Path, op.At.Local().Format("15:04:05.000"))
	}
	return true
}

// onUnguarded: the bait at path has had no guard for a moment (down), or
// has it again. Meanwhile the fast watch covers it (its folder watched, a
// read of it judged like an open the guard paused), and the log says so;
// with the fast watch off or paused, the log says the bait is on the slow
// path. A bait reached by a hard link made on purpose isn't matched by
// name here: the Security log still reports that read (docs/limitations.md).
func (s *server) onUnguarded(path string, down bool) {
	var forms []string
	if fastNT != nil {
		dir := filepath.Dir(path)
		spell := []string{dir}
		if fastSpellings != nil {
			spell = fastSpellings(dir) // (opened by 8.3 short names, in any part)
		}
		for _, d := range spell {
			if nt := fastNT(d); nt != "" {
				forms = append(forms, nt)
			}
		}
	}
	was, running := s.fast.cover(path, forms, down)
	// (Said once in a while per bait: Explorer or Search keeping a bait
	// open a moment after each look would say it every time.)
	key := strings.ToLower(path)
	switch {
	case down && running:
		if s.once("cover|"+key, coverSayEvery) {
			s.log.Printf("instant: %s has no guard for now (something keeps it open): the fast watch covers it until the guard is back", path)
		}
	case down:
		why := "it's switched off"
		switch st, plain := s.fast.state(time.Now()); st {
		case "paused":
			why = "it's paused: this " + platform.PC + " is opening files very fast"
		case "failed":
			why = "it couldn't start: " + plain
		}
		s.log.Printf("instant: %s has no guard for now (something keeps it open), and the fast watch isn't on (%s): until the guard is back, a read of it is heard through the Security log a second or two later, and one through a network share not at all", path, why)
	case was:
		if s.once("uncover|"+key, coverSayEvery) {
			s.log.Printf("instant: %s guarded again: the fast watch no longer covers it", path)
		}
	}
}

// coverSayEvery: how often the fast watch's covering a bait, and its being
// guarded again, is said for one bait.
const coverSayEvery = 10 * time.Minute

// fastBaitRead: the fast watch heard a read of a bait whose guard is down:
// judged like an open the guard paused (the reader named from the event),
// as soon as it's heard rather than when the Security log reports it.
func (s *server) fastBaitRead(path string, o fastOpen) {
	via := ""
	if o.via != "" {
		via = " through this " + platform.PC + "'s own share (" + o.via + ")"
	}
	if s.once("covered|"+strings.ToLower(path)+"|"+itoa(uint64(o.pid)), time.Minute) {
		img, _ := procinfo.ImagePath(o.pid)
		s.log.Printf("instant: %s (pid %d) opened %s%s while its guard was down: heard by the fast watch, judged as if the guard had paused it", img, o.pid, path, via)
	}
	go s.safe("covered bait read", func() { s.decideOpenOp(path, detect.OpRead, o.at, o.pid) })
}
