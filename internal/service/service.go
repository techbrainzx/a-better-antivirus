// Package service is the always-on SYSTEM service: it hears about bait
// accesses, runs the response engine, and keeps baits healthy.
//
// This file, health.go and updater.go are the same on every operating system:
// loading the configuration, running the engine and giving it its Ops, the
// health checks and updates. service_<os>.go has what isn't: how the
// program runs as a service there, and how it notices a bait being opened
// (which it reports through s.accesses, or s.decideOpen while the opener is
// held: see package detect).
package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/instant"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

var Version = "dev"

type server struct {
	// othersLimited: ABA can't look into every program here (Linux: see
	// procinfo.CanReadOthers), checked once at start.
	othersLimited bool

	// trusted: the short record of touches by programs ABA trusts
	// outright (trustedtouches.go).
	trusted *trusted.Recorder

	// live: whether its own loops still move (liveness.go).
	live         liveness
	verification atomic.Pointer[engine.TestRequest]

	backupWatches backupWatches
	accountKick   chan struct{}
	accountReady  chan struct{}
	// healthSoon asks the main loop for a health check before the next
	// 5-minute one (checkSoon).
	healthSoon chan struct{}
	stallWatch stallWatcher // the outside stall watch, when on (stallwatch.go)
	// ffFoundOnce: what Firefox's wallet guard found before a restart is
	// taken back before its first look (firefoxwallets.go).
	ffFoundOnce sync.Once
	// updatedTo: this start is the first of a new version (the one before
	// ran another): ABA's icon is started again from the new app (iconTick).
	updatedTo bool
	// linkSaid: who linkCheck last told about (so it's told once a change).
	linkSaid string

	popups popupSet // the popups waiting on screens (see popups.go)
	notes  noteSet  // the notifications waiting for an answer (see withdraw.go)

	fast fastWatch // the fast watch on your real data (fastwatch.go)
	// logDown: the system log ABA watches with (Windows' Event Log, Linux's
	// audit or journal) was stopped, since when (logdown.go).
	logDown logDown

	// wave: readers judged harmless lately, and how slowly the instant
	// guards are answering (instant's wave.go; Windows' guards use it).
	wave instant.Wave
	// degr: when the watch on the baits was only partly working (Windows:
	// the guards letting opens go on a slow PC; macOS/Linux: events
	// dropped). Shown by the health check (degraded.go).
	degr   degradedLog
	capEnd atomic.Int64 // the instant guards' hold cap last let an open go (shed_windows.go)
	// drops: a spell of dropped events (macOS, Linux: blind_unix.go), and
	// trip: the baits' last-read times looked at during it (atimetrip.go).
	drops dropState
	trip  atimeTrip
	letGo func() []uint32 // (tests: dropReleasedHolds)
	// releasing: holds dropped and their credit given as one step (the
	// release signal's handler and a health check's start both do it).
	releasing sync.Mutex
	// opensLog: one rate-limited line per bait open (openlog.go).
	opensLog     openLog
	opensLogOnce sync.Once

	log       *logx.Logger
	eng       *engine.Engine
	mu        sync.Mutex
	cfg       *config.Config
	secrets   *config.Secrets
	cliExe    string
	selfExe   string
	accesses  chan *detect.Access // bait accesses the watchers report after the fact (see package detect)
	listening chan struct{}       // closed once bait accesses are being heard (on Windows, the event-log subscription is live)
	ready     chan struct{}       // closed when the service is protecting (reported to the operating system)
	once1     sync.Once
	once2     sync.Once

	watcherMu    sync.Mutex // scheduled checks and changes reported by the OS
	watcherRetry time.Time  // earliest retry after a failed repair

	// admit (optional) says whether an access from s.accesses is about a bait,
	// for a watcher that hears about other files too. The main loop calls it,
	// so it runs after any reload that came first: an access to a bait added a
	// moment ago waits for the reload that makes it known, instead of being
	// judged against the old list and dropped.
	admit func(*detect.Access) bool

	said  map[string]time.Time // warnings raised lately, so each is raised once
	pubMu sync.Mutex
	// pubQueued: a publishSoon is waiting for its turn (it reads the state
	// once it has it, so it covers every change before then).
	pubQueued atomic.Bool
	portalWhy string // (Linux: why the portal's sign isn't seen, as last logged)
	// retireLater: decoys to retire once their genuine app has closed (bait
	// ID -> why). Their files are the app's open profile meanwhile.
	retireLater map[string]string
	// holds: bait opens held while the same program's first one is decided
	// (see decideOpenOp).
	holds openHolds
	// events: the handlers of bait events, per process (see queue.go), once
	// the main loop has started them.
	events atomic.Pointer[dispatcher]
	// noticed: programs already told in their terminal that they were frozen
	// (Linux).
	noticed map[holdKey]time.Time

	watchers // this operating system's way of noticing bait opens: service_<os>.go
	recorderState
}

func newServer(echo bool) *server {
	os.MkdirAll(paths.DataDir(), 0o755)
	exe, _ := os.Executable()
	s := &server{log: logx.New(paths.LogFile(), echo), selfExe: exe, cliExe: filepath.Join(filepath.Dir(exe), paths.CLIExe),
		accesses: make(chan *detect.Access, 1024), listening: make(chan struct{}), ready: make(chan struct{}),
		said: map[string]time.Time{}, retireLater: map[string]string{}}
	if _, err := os.Stat(s.cliExe); err != nil {
		s.cliExe = exe // dev builds: one binary
	}
	s.notes.withdraw = s.withdrawNote
	s.accountKick = make(chan struct{}, 1)
	s.accountReady = make(chan struct{}, 1)
	s.eng = engine.New(s, uint32(os.Getpid()))
	s.othersLimited = !procinfo.CanReadOthers()
	s.eng.SetEnvironLimited(s.othersLimited)
	if runtime.GOOS == "linux" {
		if s.othersLimited {
			s.log.Printf("ABA runs without the power to look into other programs here (CAP_SYS_PTRACE): a program whose settings it can't read is judged by its other signs only")
		} else {
			s.log.Printf("ABA can look into every program here")
		}
	}
	s.eng.LoadAlert = alerts.Load // (the runs you answered: see the engine's answered.go)
	s.eng.WarmScanners = true     // (your scanners' signatures checked ahead: the engine's scannerwarm.go)
	if err := s.eng.KeepBudget(filepath.Join(paths.DataDir(), "budget.json")); err != nil {
		s.log.Printf("the lineages' counts couldn't be read back (%v): counting from now", err)
	}
	s.eng.QuietRead = s.trip.quietRead // (the backup tripwire: no quick re-arm after an ignored reader, atimetrip.go)
	s.rec = recorder.New()
	s.netRec = netrec.New()
	s.initStrike()
	s.initWatchers()
	config.SlowLock = func(d time.Duration, caller string) {
		s.log.Printf("state lock held %v by %s", d.Round(time.Millisecond), caller)
	}
	config.StateRecovered = func(why string) {
		s.log.Printf("ABA's state file was damaged and has been recovered (%s); the damaged file is kept next to it", why)
	}
	return s
}

func (s *server) reload() error {
	cfg, err := config.LoadConfig()
	if err != nil {
		return err
	}
	sec, err := config.LoadSecrets()
	if err != nil {
		s.log.Printf("secrets: %v", err)
		sec = &config.Secrets{}
	}
	st, err := config.LoadState()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg, s.secrets = cfg, sec
	s.mu.Unlock()
	live := st.WatchState(cfg)
	s.eng.Configure(cfg, live)
	// Hidden or shown as you chose, before the instant-freeze guard takes
	// hold of the files again.
	s.keepHidden(cfg)
	var guarded []string
	if cfg.InstantFreeze {
		for _, bs := range live.Baits {
			if bs.Status == "retired" {
				continue
			}
			for _, f := range bs.Files {
				if f.Audit {
					guarded = append(guarded, f.Path)
				}
			}
		}
	}
	s.guard(guarded)
	if list, err := alerts.List(500); err == nil {
		if closed := closeTrusted(cfg, st, list); len(closed) > 0 {
			s.log.Printf("closed %d open alert(s) about programs you've trusted since: %v", len(closed), closed)
			s.publishSoon()
		}
	}
	s.baitsChanged(live)
	s.syncRecorder(st)
	return nil
}

// run is the service itself, until ctx is done. ctl carries what the CLI
// tells it (see svcctl.Signal); nil when run in the foreground.
func (s *server) run(ctx context.Context, ctl <-chan svcctl.Signal) error {
	s.log.Printf("ABA service %s starting (pid %d)", Version, os.Getpid())
	s.healthSoon = make(chan struct{}, 1)
	// Before anything reads where the baits are (see places.go).
	s.placesAtStart()
	s.safe("people's homes", s.homeLinks) // (before anything asks where a file is: paths.Plain)
	s.prepare()
	if err := config.LockDataDir(); err != nil {
		s.log.Printf("restricting the data folder: %v", err)
	}
	s.guardData(true)
	// Who started what before the service last stopped, for the records
	// to take back as they begin (keep.go): before reload starts them.
	s.safe("who started what", s.lineageLoad)
	if err := s.reload(); err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	// How the last run ended, and the time off that ends now: told once if
	// something ended the service (package offwatch).
	s.safe("stop record", s.offStarted)
	s.safe("sign of life", func() { offwatch.WriteAlive() })
	go s.safe("ABA's own stop check (watched)", func() { watchdog.Watch(ctx, s.watchersChanged) })
	config.UpdateState(func(st *config.State) error {
		s.updatedTo = st.ServiceVersion != "" && st.ServiceVersion != Version
		noteInstallerUpdate(st, st.ServiceVersion, Version, time.Now())
		st.ServiceVersion = Version
		st.Heartbeat = time.Now()
		st.ServiceStarted = time.Now() // (stalls since: see config.StallCounts)
		st.RecordProtection(config.ServiceStart, st.ServiceStarted)
		return nil
	})
	// Signatures cancelled by their issuer since: asked about in the
	// background, by the system's own check (provenance/revoke.go).
	provenance.StartRevocationChecks(filepath.Join(paths.DataDir(), "revoked-signatures.json"), s.log.Printf)
	s.resumePending()
	s.rehold()
	s.startTrusted()
	s.startsBegin(ctx)
	s.firstSeenStart(ctx)
	safefile.SetLog(s.log.Printf)
	// Start listening for bait access BEFORE anything slow (the startup health
	// check takes seconds): otherwise reads right after a restart or reconfigure
	// were missed. The service only reports "running" once this is live.
	// The outside stall watch, if on, ends with the service, before it
	// stops (after subCancel below: deferred calls run last first): every
	// update and uninstall stops the service before it touches ABA's files.
	defer s.endStallWatch()
	subCtx, subCancel := context.WithCancel(ctx)
	defer subCancel()
	s.startWatching(subCtx)
	select {
	case <-ctx.Done():
	case <-s.listening:
	case <-time.After(10 * time.Second):
		s.log.Printf("event log subscription not ready after 10 s; continuing")
	}
	if ctx.Err() != nil {
		s.shutdown()
		return nil
	}
	s.markReady()
	go s.accountLoop(subCtx)
	s.checkAccounts()
	s.safe("startup health check", func() { s.healthCheck(true, true) })
	// ABA's icon in the taskbar's corner, in each session (tray.go), once
	// the status it shows is fresh.
	go s.iconLoop(subCtx)
	// Times the service itself didn't get to run, and what did (stall.go).
	go s.safe("stall watch", func() { s.watchStalls(subCtx.Done()) })
	// (Test builds only: see stalllab_on.go.)
	go s.safe("stall lab", func() { s.stallLab(subCtx.Done()) })
	// File auditing switched off (Windows): back on within seconds.
	go s.safe("audit watch", func() { s.watchAudit(subCtx.Done()) })
	// A wallet add-on installed in Firefox: guarded within 30 s
	// (firefoxwallets.go).
	go s.safe("firefox wallets", func() { s.watchFirefoxWallets(subCtx.Done()) })
	// The "ABA isn't running" warning, for installs from before it (or with
	// it taken away): see package watchdog.
	go s.safe("watchdog", func() { s.checkWatchers(true) })

	// Events from one process are handled in order (so they aggregate into
	// one alert) while different processes never wait on each other, nor
	// does the loop below: see queue.go.
	events := newDispatcher(ctx.Done(), func(oa *detect.Access) {
		tok := s.live.begin(time.Now()) // (a hang is noticed: liveness.go)
		defer s.live.end(tok)
		defer func() {
			if r := recover(); r != nil {
				s.log.Printf("PANIC handling event: %v\n%s", r, debug.Stack())
			}
		}()
		if oa.Path == "" && !s.resolve(oa) {
			return
		}
		s.eng.HandleAccess(oa)
	})
	s.events.Store(events)

	health, beat := serviceTickers()
	defer health.Stop()
	defer beat.Stop()
	testDone := make(chan struct{})
	go func() {
		defer close(testDone)
		s.safe("safe test", func() { s.verificationLoop(subCtx) })
	}()
	go s.updateLoop(ctx)
	s.live.tickMain(time.Now())
	go s.safe("hang watch", func() { s.watchHang(ctx) })

	for {
		s.live.tickMain(time.Now())
		select {
		case <-ctx.Done():
			s.shutdown()
			// Let a cancelled verification close its reader before the
			// service exits. The OS allows 15s for the entire shutdown.
			select {
			case <-testDone:
			case <-time.After(3 * time.Second):
			}
			return nil
		case oa := <-s.accesses:
			if s.admit != nil && !s.admit(oa) {
				continue
			}
			events.push(oa, func(n int) {
				s.log.Printf("dropped %d bait events: too many waiting to be handled", n)
			})
		case c := <-ctl:
			if c == svcctl.Reload {
				// Bait upkeep the command line asked for, done here, as the
				// service: see install.Upkeep.
				s.safe("bait upkeep", s.upkeep)
				if err := s.reload(); err != nil {
					s.log.Printf("reload: %v", err)
				} else {
					s.checkAccounts() // release guards on disabled profiles before removing their baits
					s.log.Printf("configuration reloaded")
					// At once, not after the health check (seconds of
					// looking at every bait): the icon by the clock reads
					// whether it's switched off from the public status.
					s.publishSoon()
				}
			}
			// (A reload looks again only at the baits not fine a moment
			// ago: see recheckBait. Asked to check now, it looks at all.)
			s.safe("health check", func() { s.healthCheck(false, c != svcctl.Reload) })
		case <-s.accountReady:
			if err := s.reload(); err != nil {
				s.log.Printf("reloading protected accounts: %v", err)
			} else {
				s.publishSoon()
				// Discovery can enroll a profile or replace its baits after
				// startup. Verify just the files that still need a check.
				s.safe("health check", func() { s.healthCheck(false, false) })
			}
		case <-s.healthSoon:
			s.safe("health check", func() { s.healthCheck(false, true) })
		case <-health.C:
			s.checkAccounts()
			s.safe("health check", func() { s.healthCheck(false, true) })
			s.safe("starts with the computer", s.offCheck)
			s.safe("ABA's own stop check", s.watchersCheck)
			s.safe("notification buttons", s.linkCheck)
			s.safe("learning mode", s.dropLearningMode)
		case <-beat.C:
			if accountSessionChanged() {
				s.checkAccounts()
			}
			// (ABA's sign of life, and a quick look that its stop check is
			// still there: see offwatch/alive.go, watchdog.Quick.)
			s.safe("sign of life", s.signOfLife)
			s.saveProgress()
			s.safe("who started what", s.lineageSave) // (only a change: keep.go)
			s.safe("people's homes", s.homeLinks)     // (only when the accounts changed)
			s.safe("trusted touches", s.trusted.Flush)
			// (A program ended from outside ABA, Stop-Process or Task
			// Manager, leaves its frozen console host: let go within a
			// minute, not at the next health check, and the status says so.)
			s.safe("console hosts", func() {
				if s.letGoLonelyConsoles() {
					s.publishSoon()
				}
			})
			s.safe("holds", s.reconcileHolds)
			s.publish()
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// publish refreshes the status file anyone may read (see config.Public).
func (s *server) publish() {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.publishLocked()
}

// publishSoon is publish in the background: any number of calls while one
// waits make that one (each reads up to alerts.Window alerts).
func (s *server) publishSoon() {
	if !s.pubQueued.CompareAndSwap(false, true) {
		return
	}
	go func() {
		s.pubMu.Lock()
		defer s.pubMu.Unlock()
		s.pubQueued.Store(false) // changes from now on queue another
		s.publishLocked()
	}()
}

func (s *server) publishLocked() {
	p := s.public()
	if p == nil {
		return
	}
	if err := config.SavePublic(p); err != nil {
		s.log.Printf("status file: %v", err)
	}
}

// public: the status anyone may read, as it is now (nil: no settings yet).
func (s *server) public() *config.Public {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return nil
	}
	st, _ := config.LoadState()
	total, open, waiting, cut, latest := alerts.Summary(st)
	p := config.MakePublic(cfg, st, Version, total, open)
	p.Waiting, p.CutOff = &waiting, &cut
	if s.eng != nil {
		p.RemoteKeys = s.eng.RemoteKeysLive()
	}
	if latest != nil {
		p.Latest = &config.PublicAlert{Time: latest.Time, Test: latest.Test, Open: latest.Status == "open"}
	}
	return p
}

// afterRelease: the CLI took frozen programs off the record (resumed,
// killed, released): let go of the holds on them, and say so in the status
// anyone may read right away (the locked view reads only that).
func (s *server) afterRelease() {
	// (A run just let go may have been answered: its next step is part of
	// that alert. Read here as well as on the engine's own first look.)
	s.safe("answered runs", s.eng.RefreshAnswered)
	s.safe("console hosts", func() { s.letGoLonelyConsoles() })
	s.safe("holds", s.reconcileHolds)
	s.publish()
}

// once reports whether the warning named key is due: true at most once per every.
func (s *server) once(key string, every time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.said[key]; ok && time.Since(t) < every {
		return false
	}
	s.said[key] = time.Now()
	return true
}

// ---- holds (see procinfo.Hold) ----

// rehold puts the processes on record as frozen back under a hold after a
// service restart (the old holds were let go when the service stopped).
func (s *server) rehold() {
	st, err := config.LoadState()
	if err != nil {
		return
	}
	for _, f := range st.Frozen {
		if stillFrozen(f, procinfo.Alive, procinfo.ImagePath) {
			if err := procinfo.Hold(f.PID, f.CreateTime); err != nil {
				s.log.Printf("hold pid %d: %v", f.PID, err)
			}
		}
	}
}

// resumePending lets go of what a service that stopped mid-decision left
// frozen without a verdict (config.State.Pending): nothing holds it there,
// and nobody would know to. Only the very process (its creation time: a
// pid used again is left alone), and not one on record as frozen by an
// alert (that one is held: see rehold).
func (s *server) resumePending() {
	config.UpdateState(func(st *config.State) error {
		for _, f := range letGo(st.Pending, st.Frozen, procinfo.Alive) {
			procinfo.Resume(f.PID)
			s.log.Printf("let go of %s (pid %d): frozen while ABA was deciding about it when the service stopped", f.Image, f.PID)
		}
		st.Pending = nil
		return nil
	})
}

// letGo is what resumePending lets go of: each pending process still alive
// (the same one: alive checks its creation time) that no alert holds.
func letGo(pending, frozen []config.FrozenProcess, alive func(pid uint32, createTime int64) bool) []config.FrozenProcess {
	alerted := map[[2]int64]bool{}
	for _, f := range frozen {
		alerted[[2]int64{int64(f.PID), f.CreateTime}] = true
	}
	var out []config.FrozenProcess
	for _, f := range pending {
		if !alerted[[2]int64{int64(f.PID), f.CreateTime}] && alive(f.PID, f.CreateTime) {
			out = append(out, f)
		}
	}
	return out
}

// reconcileHolds lets go of holds on processes that are no longer on record
// as frozen: resumed or killed by you through the CLI, or gone.
func (s *server) reconcileHolds() {
	s.releasing.Lock()
	defer s.releasing.Unlock()
	s.trip.released(s.dropReleasedHolds())
}

// dropReleasedHolds is reconcileHolds' part that lets go of the holds; it
// returns the processes let go that still run (resumed: they read on
// through what they had open; a killed one can't, and gets no credit).
func (s *server) dropReleasedHolds() (running []uint32) {
	if procinfo.Held() == 0 {
		return nil
	}
	asOf := time.Now()
	st, err := config.LoadState()
	if err != nil {
		return nil
	}
	keep := map[string]bool{}
	for _, f := range st.Frozen {
		keep[procinfo.HoldName(f.PID, f.CreateTime)] = true
	}
	before := procinfo.Held()
	type held struct {
		pid uint32
		ct  int64
	}
	var let []held
	procinfo.DropHolds(asOf, func(name string) bool {
		if keep[name] {
			return true
		}
		var pid uint32
		var ct uint64
		if _, err := fmt.Sscanf(name, "%d-%x", &pid, &ct); err == nil {
			let = append(let, held{pid, int64(ct)})
		}
		return false
	})
	if n := before - procinfo.Held(); n > 0 {
		s.log.Printf("let go of %d hold(s) no longer on record", n)
	}
	for _, h := range let {
		if procinfo.Alive(h.pid, h.ct) {
			running = append(running, h.pid)
		}
	}
	return running
}

// lookAtBaits starts ABA's own look at the baits (atimeTrip.ownLook), and
// first gives the programs let go since the last one their credit
// (atimeTrip.released). In that order: the app or the CLI thaws a program
// itself and only then tells the service, so the program has read on
// before the service hears of it; a look before the credit took that read
// for one the watch missed (re-check of the final Linux line 3b).
func (s *server) lookAtBaits() (done func()) {
	letGo := s.dropReleasedHolds
	if s.letGo != nil {
		letGo = s.letGo
	}
	s.releasing.Lock()
	s.trip.released(letGo())
	s.releasing.Unlock()
	return s.trip.ownLook()
}

// ---- engine.Ops ----

func (s *server) ImagePath(pid uint32) (string, error) { return procinfo.ImagePath(pid) }
func (s *server) UserSession(pid uint32) bool          { return procinfo.UserSession(pid) }
func (s *server) Elevated(pid uint32) bool             { return procinfo.Elevated(pid) }
func (s *server) CreateTime(pid uint32) int64 {
	// (A process that has exited has none, even while the program that
	// started it still holds it: see procinfo.LiveCreateTime.)
	t, _ := procinfo.LiveCreateTime(pid)
	if t != 0 && readerQuit(pid, t) {
		return 0 // (another process, given the number of a reader that quit within the same start time step)
	}
	return t
}
func (s *server) Verify(p string) provenance.Result { return s.verifyFile(p) }
func (s *server) VerifyWithin(p string, d time.Duration) provenance.Result {
	return s.verifyLong(p, d)
}
func (s *server) SuspendTree(pid uint32) ([]uint32, error) { return s.suspendTree(pid) }
func (s *server) KillTree(pid uint32) error                { return procinfo.KillTree(pid) }
func (s *server) Forensics(pid uint32, p *alerts.Process)  { engine.ProcessDetails(pid, p) }
func (s *server) CommandLine(pid uint32) string            { c, _ := procinfo.CommandLine(pid); return c }
func (s *server) InjectedCode(pid uint32) (string, bool)   { return procinfo.InjectedCode(pid) }
func (s *server) CodePutIn(pid uint32, image string) (string, bool) {
	return procinfo.CodePutIn(pid, image)
}
func (s *server) BlockProgram(path string) error           { return netguard.BlockProgram(path) }
func (s *server) CutProcesses(pids []uint32) (bool, error) { return netguard.CutProcesses(pids) }
func (s *server) Isolate() error {
	return s.isolate()
}
func (s *server) DisableAdapters() ([]string, error)       { return netguard.DisableAdapters() }
func (s *server) Ancestors(pid uint32) []procinfo.Ancestor { return procinfo.Ancestors(pid, 8) }
func (s *server) Siblings(pid uint32) []procinfo.Ancestor {
	return procinfo.Siblings(pid, time.Minute)
}
func (s *server) RunningImage(path string) []uint32 { return procinfo.RunningImage(path) }
func (s *server) Browser(pid uint32, image string) (*procinfo.BrowserInstance, error) {
	return procinfo.Browser(pid, image)
}

// suspendTree freezes pid and what it started, and says in the log why it
// couldn't, if it couldn't.
func (s *server) suspendTree(pid uint32) ([]uint32, error) {
	frozen, err := procinfo.SuspendTree(pid)
	if err != nil {
		s.log.Printf("freezing pid %d: %v (%d frozen)", pid, err, len(frozen))
	}
	return frozen, err
}

func (s *server) UpdateState(fn func(*config.State) error) error {
	err := config.UpdateState(fn)
	// What anyone may see follows at once (a frozen program let go, a test
	// reader taken off the frozen list), not at the next heartbeat.
	s.publishSoon()
	return err
}
func (s *server) Logf(f string, a ...any) { s.log.Printf(f, a...) }

func (s *server) SaveAlert(a *alerts.Alert) error {
	err := alerts.SaveFromService(a)
	s.publishSoon()
	return err
}

func (s *server) SideLoaded(pid uint32, image string, d time.Duration) (dll, why, unsure string) {
	return s.sideLoaded(pid, image, d)
}

func (s *server) Hold(pids []uint32) {
	for _, p := range pids {
		ct, err := procinfo.CreateTime(p)
		if err != nil {
			continue
		}
		if err := procinfo.Hold(p, ct); err != nil {
			// The plain suspension still stands; it just isn't tamper-proof.
			s.log.Printf("hold pid %d: %v", p, err)
		}
	}
}

func (s *server) SuspendMore(root uint32, already []uint32) []uint32 {
	skip := map[uint32]bool{}
	for _, p := range already {
		skip[p] = true
	}
	return procinfo.SuspendTreeExcept(root, skip, func(pid uint32) bool {
		_, err := procinfo.ImagePath(pid)
		return err == nil && !s.eng.Own(pid) && !s.Elevated(pid)
	})
}

func (s *server) Resume(pids []uint32) {
	for _, p := range pids {
		procinfo.Resume(p)
	}
}

// mildWarning: a warning that froze, cut off and ended nothing (a command
// typed at a terminal that opened a bait, say). It doesn't open the app over
// what the person is doing (desktop-round-9: on Linux the app took the focus
// from the very terminal the command was typed in): an app that's open shows
// it where it is, without coming forward, and the notification says it;
// clicking that opens the app on it. A catch still opens the app.
func mildWarning(a *alerts.Alert) bool {
	if a == nil || a.Test || a.Tier != config.TierWarn || a.Process == nil {
		return false
	}
	switch a.Kind {
	case alerts.KindRead, alerts.KindWrite, alerts.KindDelete:
	default:
		return false
	}
	for _, r := range a.Actions {
		if r.OK && r.Action != config.ActionLeftRunning {
			return false
		}
	}
	return true
}

func (s *server) NotifyDesktop(a *alerts.Alert) {
	// The alert goes to the popup over a pipe: alert files are admin-only now.
	b, err := json.Marshal(notify.Envelope{Alert: alerts.ForUser(a), Lang: notify.PickedLanguage()})
	if err != nil {
		s.log.Printf("desktop notify: %v", err)
		return
	}
	s.deliver(a, b)
}

func (s *server) showPopup(a *alerts.Alert, b []byte) {
	n, err := s.popup(a, popupAlert, b)
	if err != nil {
		s.log.Printf("desktop notify: %v", err)
	} else if n == 0 {
		s.log.Printf("desktop notify: nobody logged in; alert %s kept in history", a.ID)
	}
}

// toast shows only a notification about a, from an envelope that carries no
// paths or program details (the app shows those, to administrators).
func (s *server) toast(a *alerts.Alert) {
	plan := notify.PlanFor(a)
	b, err := json.Marshal(notify.Envelope{Alert: notify.ToastAlert(a), ToastOnly: true, Toast: &plan, Lang: notify.PickedLanguage()})
	if err == nil {
		err = s.toastFor(a, b)
	}
	if err != nil {
		s.log.Printf("desktop notify (toast): %v", err)
	}
}

func (s *server) PendingTest() *engine.TestRequest {
	if tr := s.verification.Load(); tr != nil && tr.Created != 0 && s.CreateTime(tr.PID) == tr.Created {
		return tr
	}
	b, err := os.ReadFile(paths.TestFile())
	if err != nil {
		return nil
	}
	var tr engine.TestRequest
	if json.Unmarshal(b, &tr) != nil || tr.Since.After(time.Now()) || time.Since(tr.Since) >= 2*time.Minute ||
		(tr.Created != 0 && s.CreateTime(tr.PID) != tr.Created) {
		return nil
	}
	if tr.Target != "" && !tr.Reserved.IsZero() {
		tr.OnFailure = func() {
			if err := config.UpdateState(func(st *config.State) error {
				return st.RecordUnfrozen(Version, tr.Reserved)
			}); err != nil {
				s.log.Printf("record safe test result: %v", err)
			}
		}
	}
	return &tr
}

func (s *server) ClearTest() { os.Remove(paths.TestFile()) }

// retireLimit: more than one decoy "turning out to be installed" within a day
// isn't someone setting up their PC, it's something clearing ABA's baits out
// of its way (running the genuine apps is enough to make that happen).
const retireLimit = 24 * time.Hour

// mayRetire reports whether a decoy may be retired now, given how many were
// retired within retireLimit already; if not, it says so loudly.
func (s *server) mayRetire(recent int, id, name string) bool {
	if recent == 0 {
		return true
	}
	if s.once("retire|"+id, retireLimit) {
		s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Kept a decoy that something tried to get retired: "+name,
			"A second app in one day looks installed, which would make ABA remove its fake "+name+" data. That's how you'd clear baits out of the way before stealing, so ABA kept this one. If you really installed it, remove the decoy yourself with `aba configure`.", nil)
	}
	return false
}

func (s *server) RetireDecoy(id, why string) {
	st, err := config.LoadState()
	if err != nil {
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg != nil && st.Baits[id] != nil {
		if spec, ok := baits.SpecByID(cfg, id); ok && spec.Inside != nil {
			// A fake profile the real browser took for one you added: it gets
			// a new folder, it isn't retired.
			s.moveCrowdedProfiles(cfg)
			return
		}
	}
	if spec, ok := specOf(cfg, id); ok && st.Baits[id] != nil && appRunning(spec) {
		// The real app moved into the decoy and has its files open: taking
		// them away now leaves it with a broken profile (Brave said "Profile
		// error occurred"). Retired once it has closed (see healthCheck).
		s.mu.Lock()
		first := s.retireLater[id] == ""
		s.retireLater[id] = why
		s.mu.Unlock()
		if first {
			s.log.Printf("decoy %s: its real app is running with it open; retiring it once the app has closed", id)
		}
		return
	}
	s.mu.Lock()
	delete(s.retireLater, id)
	s.mu.Unlock()
	if bs := st.Baits[id]; bs == nil || !s.mayRetire(baits.RecentlyRetired(st, retireLimit), id, bs.Name) {
		return
	}
	s.guard(nil) // let go of every bait while files are removed; reload re-arms the rest
	err = config.UpdateState(func(st *config.State) error {
		s.mu.Lock()
		u := s.cfg.User
		s.mu.Unlock()
		baits.Retire(st, st.OwnerOf(st.Baits[id], u), id, why)
		return nil
	})
	if err != nil {
		s.log.Printf("retire %s: %v", id, err)
	}
	s.reload()
}

// decideOpen is for a watcher that has pid held inside its open of the bait
// at path (or has just identified it there): freeze it if it deserves it. It
// reports whether it did; the alert is then raised asynchronously.
func (s *server) decideOpen(path string, at time.Time, pid uint32) bool {
	return s.decideOpenOp(path, detect.OpRead, at, pid)
}

// decideOpenOp is decideOpen for a watcher that knows what the open asked
// for: to read the bait (OpRead), only to change it (OpWrite), or only to
// delete it (OpDelete).
func (s *server) decideOpenOp(path string, op detect.Op, at time.Time, pid uint32) bool {
	frozen, _ := s.decideOpenFull(path, op, at, pid)
	return frozen
}

// decideOpenFull is decideOpenOp, and whether the open should be refused
// where the watcher can (engine.RefusesOpen: a coding agent's search
// outside a project, not frozen but not to read the trap file either).
func (s *server) decideOpenFull(path string, op detect.Op, at time.Time, pid uint32) (frozen, refuse bool) {
	// A stealer reads with several threads at once: while its first bait
	// open is being decided (hashing it, checking its signature: up to
	// seconds on a slow PC), its other threads open more baits. Letting those
	// through meanwhile handed a real one (the doxbin.cy stub, test
	// 2026-11-30) eight more baits, wallets and seed phrases among them,
	// before it was frozen. So an open that's still held (paused inside the
	// open: see openHeld) waits for that decision, and the freeze that may
	// follow it: frozen by then, the thread never gets the file. An open
	// that has already gone through can't be held back: it's decided at once,
	// as before.
	// Frozen for a catch already (a thread of it was inside another open
	// as the freeze came): it stays frozen, whatever this open is; nothing
	// is let go for it, and the thread wakes into the freeze.
	if procinfo.HeldNow(pid) {
		s.openLine(fmt.Sprint(pid), fmt.Sprintf("instant: pid %d opened %s while frozen for a catch: kept frozen", pid, path))
		return true, false
	}
	k := holdKeyOf(pid)
	first, wait, done := s.holds.begin(k)
	if !first {
		if !s.openHeld(k) {
			return s.decideOpenAlone(path, op, at, pid)
		}
		select {
		case <-wait.done:
		case <-time.After(holdOtherOpens):
		}
		if s.holds.frozen(wait) {
			s.log.Printf("instant: pid %d opened %s while its first bait open was being decided: held until it was frozen", pid, path)
			return true, false
		}
		// Not frozen (or still undecided): judged on its own now, alongside
		// any others, not queued behind them.
		return s.decideOpenAlone(path, op, at, pid)
	}
	s.holds.takeHeld(k) // it's the first after all: its mark, if any, isn't needed
	defer func() { done(frozen) }()
	return s.decideOpenAlone(path, op, at, pid)
}

// holdKey is a process: its number and when it started (a number can be
// reused once it has ended).
type holdKey struct {
	pid uint32
	ct  int64
}

func holdKeyOf(pid uint32) holdKey {
	ct, _ := procinfo.CreateTime(pid)
	return holdKey{pid, ct}
}

// openHolds tracks, per process, the bait open being decided right now, and
// the other opens by it that are still held (paused inside the open) and may
// wait for it.
type openHolds struct {
	mu   sync.Mutex
	m    map[holdKey]*openHold
	held map[holdKey]int
}

// openHold is one decision in progress: done is closed when it ends, and
// frozen then says whether the process was frozen.
type openHold struct {
	done   chan struct{}
	frozen bool
}

// begin starts deciding about k's open. The first caller gets first=true
// and must call end with the outcome; while that's pending, others get
// first=false and the hold to wait on.
func (h *openHolds) begin(k holdKey) (first bool, wait *openHold, end func(frozen bool)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[holdKey]*openHold{}
	}
	if w := h.m[k]; w != nil {
		return false, w, nil
	}
	w := &openHold{done: make(chan struct{})}
	h.m[k] = w
	return true, w, func(frozen bool) {
		h.mu.Lock()
		w.frozen = frozen
		delete(h.m, k)
		h.mu.Unlock()
		close(w.done)
	}
}

// frozen reports how w ended (false while it's still pending).
func (h *openHolds) frozen(w *openHold) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return w.frozen
}

// pending reports whether a decision about k is in progress.
func (h *openHolds) pending(k holdKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m[k] != nil
}

// markHeld notes that k's next reported open is still held by its watcher
// (Windows: reported from the oplock break, before letting go).
func (h *openHolds) markHeld(k holdKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held == nil {
		h.held = map[holdKey]int{}
	}
	h.held[k]++
}

// takeHeld uses up one markHeld for k.
func (h *openHolds) takeHeld(k holdKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held[k] == 0 {
		return false
	}
	if h.held[k]--; h.held[k] == 0 {
		delete(h.held, k)
	}
	return true
}

// decideOpenAlone decides one bait open by pid (see decideOpenOp).
func (s *server) decideOpenAlone(path string, op detect.Op, at time.Time, pid uint32) (frozen, refuse bool) {
	ok, why := s.eng.DecideInstantOpWhy(pid, path, op)
	if !ok && engine.RefusesOpen(why) {
		s.openLine(fmt.Sprint(pid), fmt.Sprintf("instant: pid %d not frozen: %s", pid, why))
		return false, true
	}
	if !ok {
		s.openLine(fmt.Sprint(pid), fmt.Sprintf("instant: pid %d let through: %s", pid, why))
		if ct, err := procinfo.CreateTime(pid); err == nil && engine.PassesWave(why) {
			s.wave.Harmless(instant.Reader{PID: pid, Created: ct})
		}
		if why == engine.WhyExited || procinfo.Exited(pid) {
			// It read the bait and left before it could be looked at: reported
			// like a reader whose freeze failed (reportUnfrozen), when ABA's
			// record of process starts knows what it was. Otherwise Windows'
			// own word of the read is all there is (and in the test none came).
			// (Exited: a reader that quit while its starter still holds its
			// process. Windows keeps the process then, with its start time, but
			// no longer says its program: test 2026-12-10, findstr.exe "let
			// through: can't see its executable".)
			if oa, known := exitedOpener(pid, path, op, at, s.startOrSeen); known {
				s.reportUnfrozen(oa)
			} else {
				s.log.Printf("instant: pid %d had exited and ABA's record of process starts doesn't know it: left to the event log", pid)
			}
		}
		return false, false
	}
	return s.freezeOpener(path, op, at, pid, why), false
}

// freezeOpener freezes pid, which opened the bait at path, as the instant
// path decided (why), and raises its alert.
func (s *server) freezeOpener(path string, op detect.Op, at time.Time, pid uint32, why string) bool {
	if ct, err := procinfo.CreateTime(pid); err == nil {
		s.wave.Suspect(instant.Reader{PID: pid, Created: ct})
	}
	// Usually the opener and what it started; for a browser a stealer
	// started, that whole browser and the stealer (see engine's host.go).
	roots, instance := s.eng.InstantRoots(pid)
	// (Who it is, before the freeze: one that fails because it's exiting
	// may be gone a moment later.)
	ct, _ := procinfo.CreateTime(pid)
	img, _ := procinfo.ImagePath(pid)
	if img == "" {
		// Exiting already: who it was, as read while it was paused in the
		// open, or from the record of process starts (never "unknown", which
		// reads as a remote read over the network: test 2026-12-10, certutil).
		_, img = s.startOrSeen(pid, at)
	}
	frozen, err := procinfo.SuspendTree(roots[0])
	frozeAt := time.Now()
	for _, r := range roots[1:] {
		frozen = append(frozen, s.SuspendMore(r, frozen)...)
	}
	if err != nil && len(frozen) == 0 {
		s.eng.Unclaim(pid)
		s.log.Printf("instant freeze of pid %d failed: %v; reporting its open without it", pid, err)
		s.reportUnfrozen(&detect.Access{PID: pid, Path: path, Op: op, Time: at, Created: ct, Image: img})
		return false
	}
	if ct != 0 && len(frozen) > 0 && s.CreateTime(pid) != ct {
		// Right after the freeze: still the one that opened the bait? It
		// had quit, and its number went to another program before the
		// freeze took: all of that is let go at once, and the open is
		// judged as one by a reader that had exited (nothing more is done
		// to that number).
		s.Resume(frozen)
		for _, p := range frozen {
			procinfo.SettleHold(p)
		}
		s.eng.Unclaim(pid)
		s.log.Printf("instant: pid %d had quit and its number was another program's when ABA froze it: let go of %d process(es) at once; judged as a reader that had exited", pid, len(frozen))
		s.reportUnfrozen(&detect.Access{PID: pid, Path: path, Op: op, Time: at, Created: ct, Image: img, Exited: true})
		return false
	}
	if instance {
		s.eng.ClaimAll(frozen)
		s.log.Printf("instant: %s", why)
	}
	how := ""
	switch op {
	case detect.OpWrite:
		how = " to change it"
	case detect.OpDelete:
		how = " to delete it"
	}
	s.log.Printf("instant freeze: %s (pid %d) opened %s%s; frozen %d ms after the open", img, pid, path, how, frozeAt.Sub(at).Milliseconds())
	// Its internet goes in the same step, not seconds later with the alert
	// (test 2026-12-10: a "frozen" stealer kept connecting for 16 s): by
	// process, every connection, what it had open too. The alert's own cut
	// (its program's file) follows as before.
	// The safe test exercises a freeze only. The same identity and
	// bait checks apply here as in the full decision below.
	if s.cutsCaught() && !s.PendingTest().VerifiesOpen(pid, ct, path, op, at) {
		if err := netguard.CutCaught(frozen); err != nil {
			s.log.Printf("instant freeze: cutting the internet of pid %d at once: %v", pid, err)
		} else {
			s.log.Printf("instant freeze: internet of %s cut %d ms after the open", config.Processes(len(frozen)), time.Since(at).Milliseconds())
		}
	}
	go s.safe("instant-freeze alert", func() {
		if s.eng.HandleFrozenOpen(&detect.Access{PID: pid, Created: ct, Path: path, Op: op, Time: at, FrozeAt: frozeAt}, frozen) {
			return // already released, any newer hold belongs to another decision
		}
		// What the alert didn't keep frozen (a test reader, a catch it let
		// go) loses the freeze's lock; what it kept is held by now.
		for _, p := range frozen {
			procinfo.SettleHold(p)
		}
	})
	return true
}

// cutsCaught reports whether a catch cuts the program's internet (the
// critical tier's actions, as set).
func (s *server) cutsCaught() bool {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	return cfg != nil && config.Has(cfg.ActionsFor(config.TierCritical), config.ActionBlockProgram)
}

// exitedOpener is the open of path by pid, which had exited before the
// instant path could look at it, as the event log's handlers take it: the
// process it was, from ABA's record of process starts (startOf). known is
// false when the record doesn't know it.
func exitedOpener(pid uint32, path string, op detect.Op, at time.Time, startOf func(uint32, time.Time) (int64, string)) (oa *detect.Access, known bool) {
	ct, img := startOf(pid, at)
	if ct == 0 || img == "" {
		return nil, false
	}
	return &detect.Access{PID: pid, Path: path, Op: op, Time: at, Created: ct, Image: img}, true
}

// startOrSeen is pid's start time and program as of at: from ABA's record of
// process starts, else as the bait's guard read it while it was paused in
// its open (instant.SeenImage; Windows).
func (s *server) startOrSeen(pid uint32, at time.Time) (int64, string) {
	ct, img := s.StartOf(pid, at)
	if img != "" {
		return ct, img
	}
	c, _ := procinfo.CreateTime(pid)
	if i, ok := instant.SeenImage(pid, c); ok {
		if ct == 0 {
			ct = c
		}
		return ct, i
	}
	return ct, img
}

// reportUnfrozen hands an open that the instant path decided to freeze,
// but couldn't (the program was already exiting: a stealer that read its
// bait and left), to the event log's handlers, as if its word of the read
// had come: it's reported like any reader that wasn't frozen in time.
// Windows' own word of that read, if it comes, is handled after it, in
// order, and joins the same alert. Without this, a reader whose freeze
// failed was left to that word alone, and in the test (B15) none came.
func (s *server) reportUnfrozen(oa *detect.Access) {
	if d := s.events.Load(); d != nil {
		d.push(oa, nil)
		return
	}
	go s.safe("unfrozen open alert", func() { s.eng.HandleAccess(oa) })
}

// registerOwn tells the engine that p, just started by the service from
// ABA's own verified file, is ABA itself while it runs (engine's own.go:
// by its process number and start time, never by its file).
func (s *server) registerOwn(p *os.Process) {
	if p == nil || s.eng == nil {
		return
	}
	pid := uint32(p.Pid)
	s.eng.RegisterOwn(pid, s.CreateTime(pid))
}

// IsSelf reports whether image is a copy of ABA's own executable (see
// isSelf in filesafety_<os>.go). (A path check isn't enough: the CLI may run
// from Downloads or a build folder.)
func (s *server) IsSelf(image string) bool { return image != "" && s.isSelf(image) }

// Hash returns a file's SHA-256 ("" when it couldn't be read safely in
// time: see hashFile).
func (s *server) Hash(image string) string {
	if image == "" {
		return ""
	}
	return s.hashFile(image)
}

// shutdown also runs when the service stops while waiting for its first subscription.
func (s *server) shutdown() {
	s.fast.stop()
	s.safe("who started what", s.lineageSave)
	s.offStopped()
	s.saveProgress()
	s.trusted.Flush()
	s.stopWatching()
	s.netOff("the service stopped")
	// Let go of every hold properly (what's frozen stays suspended): a
	// hold that's simply dropped kills its process.
	procinfo.DropHolds(time.Now().Add(time.Hour), func(string) bool { return false })
	s.closePopups()
	s.log.Printf("service stopping")
}

func (s *server) markReady() { s.once2.Do(func() { close(s.ready) }) }

// safe runs fn and, if it panics, logs the panic with its stack instead of
// crashing the service (which would drop the alert or response in progress).
func (s *server) safe(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Printf("PANIC in %s: %v\n%s", name, r, debug.Stack())
		}
	}()
	fn()
}

// formerCopy is a file that was a bait, moved away (see formerCopies).
type formerCopy struct {
	id     string
	where  string // its path now ("" if it's gone)
	exists bool   // false: deleted for good
}

func (s *server) Resolve(image, cmdline, cwd, sid string) *hosted.Target {
	return hosted.Machine(image, cmdline, cwd, sid, true)
}

func (s *server) Examine(p string, o safefile.Options) safefile.Facts {
	f := safefile.Look(p, o)
	rememberHash(f) // (a fingerprint read after the alert makes matching a rule pinned to it cheap)
	return f
}

func (s *server) Modules(pid uint32) ([]string, bool) { return procinfo.Modules(pid) }

func (s *server) FileID(p string) (string, bool) { return s.baitPathID(p) }

func noteInstallerUpdate(st *config.State, was, now string, at time.Time) {
	if was == "" || was == now {
		return
	}
	if st.Update != nil && st.Update.UpdatedTo == now && at.Sub(st.Update.UpdatedAt) < time.Hour {
		return // `aba update` recorded it already
	}
	st.RecordInstall(now, at)
	st.Update.LastResult = "updated from " + was + " to " + now + " by the installer"
}

// openLine writes one line about a bait open, rate-limited (see openlog.go).
func (s *server) openLine(who, text string) {
	s.opensLogOnce.Do(func() { s.opensLog.logf = s.log.Printf })
	s.opensLog.line(who, text)
}

// checkSoon has a health check run after d (once, however often it's
// asked before then), on the main loop like the others.
func (s *server) checkSoon(d time.Duration) {
	ch := s.healthSoon
	if ch == nil {
		return
	}
	time.AfterFunc(d, func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	})
}

// upkeep does the bait upkeep the command line asked for (install.Upkeep):
// as the service, the one process of ABA's own let go reading a bait
// (round 2, 2026-12-14). Each on the configuration as it is now.
func (s *server) upkeep() {
	for _, ask := range install.TakeUpkeep() {
		cfg, err := config.LoadConfig()
		said := ""
		if err == nil {
			said, err = install.DoUpkeep(cfg, ask.Op, ask.Arg)
		}
		s.log.Printf("bait upkeep %s %s, asked by the command line: %s (err %v)", ask.Op, ask.Arg, said, err)
		if err := install.UpkeepDone(ask, said, err); err != nil {
			s.log.Printf("bait upkeep %s: could not say it's done: %v", ask.ID, err)
		}
	}
}
