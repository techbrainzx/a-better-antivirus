package service

// The flight recorder in the service: which real stores there are, keeping
// them watched (through the operating system's way of doing it, in
// service_<os>.go: watchStores), and the background check that reads it after a catch.
//
// The recorder never raises an alert. Only the status of the watches goes
// into the coverage snapshot, never any opens.

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

// recorderState is what the service keeps about the recorder.
type recorderState struct {
	rec    *recorder.Recorder
	recMu  sync.Mutex // one sync at a time
	synced time.Time  // when the stores were last found fully watched
	// recWhy says why the recorder can't watch anything at all ("" if it
	// can): this system's watcher couldn't start.
	recWhy string

	// The network record: what programs sent, for the background check (see
	// package netrec). It runs while the flight recorder is on.
	netRec    *netrec.Record
	netMu     sync.Mutex
	netCancel context.CancelFunc

	// startRec is macOS's and Linux's record of which process started which
	// (Windows' is the network record, from the same ETW session): what a
	// caught program started that ran on without it is frozen with it (see
	// Offspring). It runs always, flight recorder or not. nil on Windows.
	startRec *netrec.Record

	// kept is what the last run of the service kept of who started what,
	// for the record to take back as it begins (keep.go; nil: nothing);
	// keptSum is what lineageSave last wrote down, so it writes only a
	// change.
	kept    *netrec.Kept
	keptMu  sync.Mutex
	keptSum [32]byte
}

// netOn starts the network record, if it isn't running.
func (s *server) netOn() {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	if s.netCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.netCancel = func() { cancel(); <-done }
	go func() {
		defer close(done)
		recorderSchedule(ctx, func() error { return netrec.Watch(ctx, s.netRec, s.log.Printf) }, s.log.Printf)
	}()
}

func recorderSchedule(ctx context.Context, watch func() error, logf func(string, ...any)) {
	for ctx.Err() == nil {
		err := watch()
		if ctx.Err() != nil || errors.Is(err, platform.ErrUnsupported) {
			return
		}
		logf("network record: %v; trying again in a minute", err)
		sleep(ctx, time.Minute)
	}
}

// netOff stops the network record.
func (s *server) netOff(why string) {
	s.netMu.Lock()
	stop := s.netCancel
	s.netCancel = nil
	s.netMu.Unlock()
	if stop != nil {
		stop()
		s.netRec.Stopped(time.Now(), why)
	}
}

// Lineage is what started pid (created at createTime), as ABA's record of
// process starts saw it: see engine.Ops. On Windows the network record
// keeps it, with processes' creation times as FILETIMEs (100 ns since
// 1601); on macOS and Linux the start record (recordedStarters).
func (s *server) Lineage(pid uint32, createTime int64) []procinfo.Ancestor {
	if runtime.GOOS != "windows" {
		return s.unixLineage(pid, createTime)
	}
	if s.netRec == nil || createTime <= 0 {
		return nil
	}
	var out []procinfo.Ancestor
	for _, f := range s.netRec.Lineage(pid, fromFileTime(createTime), 8) {
		out = append(out, forebearAncestor(f))
	}
	return out
}

// forebearAncestor is f (a process up the chain, as the record saw it) as
// the engine's ancestors list it.
func forebearAncestor(f netrec.Forebear) procinfo.Ancestor {
	return procinfo.Ancestor{PID: f.PID, Image: f.Image, CreateTime: toFileTime(f.Start), Exited: !f.Exit.IsZero(), CmdLine: f.CmdLine,
		Claimed: f.Claimed, Unconfirmed: f.Unconfirmed}
}

// Origin is how the process pid created at createTime came to be, as
// ABA's record of process starts saw it (Windows: see netrec's origin.go):
// real is what really started it, where that isn't the parent it named
// (faked; real.PID 0 when the record can't name it), with that parent's
// name in real.Claimed; confirmed is false where the record didn't see it
// start. ok false: the record can't say (or this isn't Windows).
func (s *server) Origin(pid uint32, createTime int64) (real procinfo.Ancestor, faked, confirmed, ok bool) {
	if runtime.GOOS != "windows" || s.netRec == nil || createTime <= 0 {
		return procinfo.Ancestor{}, false, false, false
	}
	f, claimed, faked, confirmed, ok := s.netRec.Origin(pid, fromFileTime(createTime))
	if !ok {
		return procinfo.Ancestor{}, false, false, false
	}
	if f.PID != 0 {
		real = forebearAncestor(f)
	}
	real.Claimed = claimed
	return real, faked, confirmed, true
}

// ShellInput is where the shell pid takes its commands from (Windows: a
// console, or a pipe or a file; started out of sight): see classify's
// TypedWindow.
func (s *server) ShellInput(pid uint32) procinfo.ShellInput { return procinfo.ShellInputOf(pid) }

// LineageNow is Lineage without waiting for the record to catch up
// (netrec.Record.LineageNow): late says more may still be on its way.
// For the instant decision, which must never wait before the freeze.
func (s *server) LineageNow(pid uint32, createTime int64) (out []procinfo.Ancestor, late bool) {
	if runtime.GOOS != "windows" || s.netRec == nil || createTime <= 0 {
		return nil, false
	}
	fs, late := s.netRec.LineageNow(pid, fromFileTime(createTime), 8)
	for _, f := range fs {
		out = append(out, forebearAncestor(f))
	}
	return out, late
}

// StartOf is when the process pid that was running at at started (its
// create time, as procinfo gives it), and its program, as ABA's record of
// process starts saw it: see engine.Ops. 0 where the record can't say for
// sure. A reader of your keys that ended within a millisecond is named by
// it (Linux: from the exec report, see netrec.Record.Execed).
func (s *server) StartOf(pid uint32, at time.Time) (int64, string) {
	if runtime.GOOS != "windows" {
		return s.unixStartOf(pid, at)
	}
	if s.netRec == nil || pid == 0 {
		return 0, ""
	}
	start, image, ok := s.netRec.StartOf(pid, at)
	if !ok {
		return 0, ""
	}
	return toFileTime(start), image
}

// RecordedCommandLine is the command line ABA's record of process starts
// kept for the process pid created at createTime ("" if none): the script
// an interpreter that has ended ran. See engine.Ops.
func (s *server) RecordedCommandLine(pid uint32, createTime int64) string {
	rec := s.startRecord()
	if rec == nil || pid == 0 {
		return ""
	}
	start, ok := startOnRecord(createTime)
	if !ok {
		return ""
	}
	return rec.CommandLineOf(pid, start)
}

// Offspring is what the process pid (created at createTime) started, and
// what those started, as ABA's record of process starts saw it, whoever
// their parent is now: see engine.Ops. A running one is only said to run
// where its live start matches the record's (a PID used again since is
// someone else).
func (s *server) Offspring(pid uint32, createTime int64) []engine.Offspring {
	rec := s.startRecord()
	if rec == nil || createTime <= 0 {
		return nil
	}
	start, ok := startOnRecord(createTime)
	if !ok {
		return nil
	}
	var out []engine.Offspring
	for _, o := range rec.Offspring(pid, start, netrec.OffspringLimits{Depth: engine.DetachedDepth, Max: engine.DetachedMax}) {
		// (Started on the time of day: Linux's record keeps time since boot.)
		x := engine.Offspring{PID: o.PID, PPID: o.PPID, NamedPPID: o.NamedPPID, Image: o.Image, Started: recordToWall(o.Start), Exited: !o.Exit.IsZero(), Depth: o.Depth}
		// Running or not as the record says, the system decides: a stop
		// report is evidence too (one another program wrote would make a
		// running process look gone, and so never frozen). On Windows only
		// the exact creation time ties it to the running process (a report
		// written before that process existed can't give it).
		if ct, err := procinfo.LiveCreateTime(o.PID); err == nil {
			if live, ok := startOnRecord(ct); ok && sameProcessStart(runtime.GOOS, live, o.Start) {
				x.CreateTime, x.Exited = ct, false
			}
		}
		if x.CreateTime == 0 && !x.Exited {
			// Not running, or not the one the record saw: what it started
			// is still followed, nothing is done to the PID.
			x.Exited = true
		}
		out = append(out, x)
	}
	return out
}

// sameProcessStart says whether a running process created at live is the
// one the record saw start at recorded: on Windows only the exact creation
// time (the start report carries the kernel's own); elsewhere the record
// is the kernel's, on its own clock (Linux: time since boot), within a
// second.
func sameProcessStart(platform string, live, recorded time.Time) bool {
	if platform == "windows" {
		return !live.IsZero() && live.Equal(recorded)
	}
	return durAbs(live.Sub(recorded)) < time.Second
}

// fileTimeEpoch is 1970 in FILETIME's units (100 ns since 1601).
const fileTimeEpoch = 116444736000000000

func fromFileTime(ft int64) time.Time { return time.Unix(0, (ft-fileTimeEpoch)*100) }

func toFileTime(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()/100 + fileTimeEpoch
}

// syncRecorder works out the real stores again and makes sure they're
// watched. It runs after every reload and health check, in the background:
// putting watches on folders can take a moment (on Windows, an audit rule
// is passed on to every file in the folder).
func (s *server) syncRecorder(st *config.State) {
	go s.safe("flight recorder", func() {
		s.recMu.Lock()
		defer s.recMu.Unlock()
		s.mu.Lock()
		cfg := s.cfg
		s.mu.Unlock()
		if cfg == nil {
			return
		}
		if !recorder.WatchesStores(cfg) {
			s.rec.SetStores(nil, nil)
			s.saveRecorderHealth(nil, true)
			s.watchStores(nil)
			s.fastReadSync(cfg, nil)
			if cfg.Activity.On {
				s.netOn()
			} else {
				s.netOff("it's switched off (turn it on " + "in Settings > Traps" + ")")
			}
			return
		}
		switch {
		case !cfg.NoRecorder, cfg.Activity.On, len(cfg.Untrusted) > 0:
			// (Untrusted folders need it on Windows: what an untrusted
			// program started, and its first try to go online.)
			s.netOn()
		default:
			// (The recorder is off, its watch kept for "Protect my real
			// data" only: the network record as with the recorder off.)
			s.netOff("it's switched off (turn it on " + "in Settings > Traps" + ")")
		}
		var made []string // folders ABA made for its decoys
		for _, bs := range st.Baits {
			if bs.Status != "retired" {
				made = append(made, bs.CreatedDirs...)
			}
		}
		s.ffFoundOnce.Do(ffFoundLoad)
		stores := accountStores(cfg, st)
		ffFoundSave(s.log.Printf)
		isBait := func(p string) bool { _, ok := s.eng.IsBait(p); return ok }
		s.rec.SetStores(stores, isBait)
		now := time.Now()
		why, gap := s.watchStores(stores)
		s.fastReadSync(cfg, stores)
		check := recorder.NewStoreCheck()
		for _, store := range stores {
			// Only the real files count: where ABA planted a decoy of an app
			// that isn't installed (a Brave profile on a Mac without Brave),
			// its folder holds baits (and their decoy's other files) alone,
			// and the report mustn't say ABA was watching "your Brave"
			// (Mac VM pass, 2026-12-09).
			real := realFiles(store.Resolve(), isBait, made)
			watched := false
			switch {
			case len(store.Dirs()) == 0 || real == 0:
				s.rec.Absent(store.ID, now)
				real = 0
			case s.recWhy != "":
				s.rec.NotWatching(store.ID, now, s.recWhy)
			case why[store.ID] != "":
				s.rec.NotWatching(store.ID, now, why[store.ID])
			default:
				if gap[store.ID] != "" && !s.synced.IsZero() {
					// Opens between the last check and now may have been
					// missed: the watch ends there, and starts again now.
					s.rec.NotWatching(store.ID, s.synced, gap[store.ID])
				}
				s.rec.Watching(store.ID, real, now)
				watched = true
			}
			check.Observe(store.ID, store.Kind, real, watched)
		}
		s.synced = now
		s.rec.Prune()
		s.saveRecorderHealth(check.Snapshot(now), true)
	})
}

// realFiles counts the files of a store that are the app's own: not a bait,
// and not beside one in a folder ABA made (made: the folders it created for
// its decoys). A decoy's other files, such as the lock and log files of a
// wallet's database, sit in the bait's folder: ABA made them too. A bait put
// into a folder of yours is another matter: the spare SSH key sits among your
// real keys in ~/.ssh, and counting those as the decoy's made the report say
// "your SSH keys: absent" on every machine with that bait (Linux night,
// 2026-12-10).
func realFiles(files []string, isBait func(string) bool, made []string) int {
	ours := func(dir string) bool {
		for _, m := range made {
			if paths.Same(dir, m) || paths.Under(dir, m) {
				return true
			}
		}
		return false
	}
	planted := map[string]bool{}
	for _, p := range files {
		if d := filepath.Dir(p); isBait(p) && ours(d) {
			planted[d] = true
		}
	}
	n := 0
	for _, p := range files {
		if !isBait(p) && !planted[filepath.Dir(p)] {
			n++
		}
	}
	return n
}

// refreshRecorderHealth puts what the recorder now watches in the saved
// health list (and the status file) when it changed: the health check
// writes its line while the sync it started is still going, so after every
// start (boot, install, update) the app said "Needs a look: watching 0 of
// the 10 places" until the next check, 5 minutes on (Mac VM pass, 2026-12-09).
func (s *server) refreshRecorderHealth() {
	s.saveRecorderHealth(nil, false)
}

func (s *server) saveRecorderHealth(coverage *config.RealCoverage, synced bool) {
	var fresh []config.HealthItem
	s.recorderHealth(func(name string, ok bool, detail string, lasting ...string) {
		fresh = append(fresh, healthItem(name, ok, detail, lasting))
	})
	changed := false
	if err := config.UpdateState(func(st *config.State) error {
		changed = mergeRecorderHealth(st, fresh, coverage, synced)
		return nil
	}); err != nil {
		s.log.Printf("saving flight recorder health: %v", err)
		return
	}
	if changed {
		s.publishSoon()
	}
}

// Only a store sync can renew or clear the private evidence. A health-only
// refresh (e.g. fast watch paused) must leave it alone. The return value
// describes changes to the health lines that go in the public status.
func mergeRecorderHealth(st *config.State, fresh []config.HealthItem, coverage *config.RealCoverage, synced bool) bool {
	if synced {
		st.RealCoverage = coverage
	}
	changed := mergeHealth(st.Health, fresh)
	if changed {
		st.ReviewKnown(st.Health, time.Now())
	}
	return changed
}

// mergeHealth replaces the items of health named like those in fresh (an
// item not there yet is left out: the next check adds it in its place) and
// says whether anything changed.
func mergeHealth(health, fresh []config.HealthItem) bool {
	changed := false
	for _, f := range fresh {
		for i := range health {
			if health[i].Name == f.Name && (health[i].OK != f.OK || health[i].Detail != f.Detail) {
				health[i] = f
				changed = true
			}
		}
	}
	return changed
}

// recorderHealth says how the recorder is doing, for `aba doctor`.
func (s *server) recorderHealth(add func(name string, ok bool, detail string, lasting ...string)) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	switch {
	case cfg == nil:
	case cfg.NoRecorder:
		add("Flight recorder", true, "off (turn it on "+"in Settings > Traps"+"): after a catch, ABA can't say whether the program had been at your real data")
	case s.recWhy != "":
		add("Flight recorder", false, s.recWhy, "recorder", config.StateOf(s.recWhy))
	default:
		st := s.rec.Status()
		add("Flight recorder", st.Stores-st.Absent <= 0 || st.Watched > 0,
			fmtRecorder(st))
		ns := s.netRec.Status()
		switch {
		case ns.Running:
			add("Network record", true, fmt.Sprintf("on since %s: notes which programs send data off this %s, so after a catch ABA can say whether anything left (it never alerts on its own)",
				ns.Since.Local().Format("Jan 2 15:04"), platform.PC))
		case runtime.GOOS != "windows":
			// Not there yet: nothing to check.
		default:
			add("Network record", false, "not running: "+ns.Why+". After a catch, ABA can't say whether anything left this "+platform.PC, "network-record", config.StateOf(ns.Why))
		}
	}
	s.fastHealth(cfg, add)
}

func fmtRecorder(st recorder.Status) string {
	if st.Stores-st.Absent <= 0 {
		// (a fresh system with no browser, wallet or key on it yet: not
		// "watching 0 of the 0 places", Ubuntu VM 2026-12-09)
		return "on, nothing to watch yet: no browser, wallet or key on this " + platform.PC + " so far. It starts watching any that come along"
	}
	return fmt.Sprintf("on, watching %d of the %d places your passwords, cookies, wallets and keys are kept (it never alerts on its own)", st.Watched, st.Stores-st.Absent)
}
