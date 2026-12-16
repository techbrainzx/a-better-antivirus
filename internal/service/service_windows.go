package service

// The service on Windows: run by the service control manager, and hearing
// about bait opens two ways. Package instant holds an oplock on every bait, so
// Windows pauses whoever opens one and the service can freeze it right there;
// the Security event log reports every read a moment later, as the backup.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/instant"
	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// ResumeProvisional pins the verified reader's process object until its
// temporary suspension and caught mark have both been released. A PID
// cannot be recycled while this handle is open.
func (s *server) ResumeProvisional(pid uint32, created int64) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if ct, err := procinfo.CreateTime(pid); err != nil || ct != created || ct == 0 {
		return errors.New("the suspended reader is no longer present")
	}
	return procinfo.Resume(pid)
}

// Run runs as a Windows service, or in the foreground when console is true.
func Run(console bool) error {
	if console {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s := newServer(true)
		return s.run(ctx, nil)
	}
	// A service has no console: without this, a crash (an unrecovered panic in
	// some goroutine, a fatal runtime error) leaves no trace at all.
	os.MkdirAll(paths.DataDir(), 0o755)
	if f, err := os.OpenFile(filepath.Join(paths.DataDir(), "crash.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		fmt.Fprintf(f, "--- service %s started %s (pid %d)\n", Version, time.Now().Format(time.RFC3339), os.Getpid())
		debug.SetCrashOutput(f, debug.CrashOptions{})
	}
	return svc.Run(paths.ServiceName, &handler{})
}

type handler struct{}

// How often a starting service tells Windows it is still starting, and how
// long it may take before it gives up (past svcctl.StartWait, Setup's wait).
const (
	startBeat  = 5 * time.Second
	startLimit = 5 * time.Minute
)

func (h *handler) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptParamChange | svc.AcceptSessionChange
	status <- svc.Status{State: svc.StartPending, WaitHint: uint32(2 * startBeat / time.Millisecond)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newServer(false)
	done := make(chan error, 1)
	ctl := make(chan svcctl.Signal, 4)
	go func() { done <- s.run(ctx, ctl) }()
	// Report "running" only once bait access is actually being watched, so
	// `aba install` returns when protection is live, not before.
	// (While it gets ready, Windows is told every few seconds that it is
	// still starting and roughly how much longer, so a slow PC (an old disk,
	// an antivirus scanning the files, a busy boot) is never taken for a
	// hung one. Setup waits up to svcctl.StartWait, then says ABA is still
	// starting; the limit here is well past that.)
	beat := time.NewTicker(startBeat)
	defer beat.Stop()
	limit := time.After(startLimit)
	checkpoint := uint32(0)
wait:
	for {
		select {
		case <-s.ready:
			break wait
		case err := <-done:
			if err != nil {
				s.log.Printf("service failed to start: %v", err)
				return false, 1
			}
			return false, 0
		case <-beat.C:
			checkpoint++
			status <- svc.Status{State: svc.StartPending, CheckPoint: checkpoint, WaitHint: uint32(2 * startBeat / time.Millisecond)}
		case <-limit:
			s.log.Printf("service initialization timed out")
			cancel()
			procinfo.DropHolds(time.Now().Add(time.Hour), func(string) bool { return false })
			return false, 1
		}
	}
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.SessionChange:
				switch c.EventType {
				case windows.WTS_CONSOLE_CONNECT, windows.WTS_REMOTE_CONNECT, windows.WTS_SESSION_LOGON, windows.WTS_SESSION_UNLOCK:
					s.checkAccounts()
				}
			case svc.Stop, svc.Shutdown:
				goingDown.Store(c.Cmd == svc.Shutdown)
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
				// Whatever the service was in the middle of: never exit with holds
				// in place. A hold that's dropped, not released, kills its process.
				procinfo.DropHolds(time.Now().Add(time.Hour), func(string) bool { return false })
				return false, 0
			case svc.ParamChange, svcctl.ControlCheckNow:
				sig := svcctl.CheckNow
				if c.Cmd == svc.ParamChange {
					sig = svcctl.Reload
				}
				select {
				case ctl <- sig:
				default:
				}
			case svcctl.ControlRepairWebView2:
				go s.safe("WebView2 repair", s.repairWebView2)
			case svcctl.ControlReleased:
				// Right away, not when the main loop gets to it: someone is
				// waiting for their program to run again.
				go s.afterRelease()
			}
		case err := <-done:
			if err != nil {
				s.log.Printf("service stopped with error: %v", err)
				cancel()
				return false, 1 // non-zero exit -> SCM recovery restarts us
			}
			return false, 0
		}
	}
}

// watchers is what the service keeps for noticing bait opens on Windows.
type watchers struct {
	sub   *evtlog.Subscription
	watch *instant.Watcher

	baitIDs map[string]string    // file identity -> bait path (to recognise a bait under another name)
	notBait map[string]time.Time // audited paths that turned out not to be baits
	opens   map[uint32]openSeen  // what instant freeze last saw each program open

	// The flight recorder's folders (see watchStores): lower-case path ->
	// path, those found too busy to audit (and since when), and how many
	// opens each has logged this hour.
	recDirs   map[string]string
	recOwners map[string]config.UserInfo
	recBusy   map[string]time.Time
	recCount  recCounts            // audited opens per folder and program (recbudget.go)
	recFlood  map[string]time.Time // programs said to flood a store's folder, when

	// The real stores' files and folders by identity: a store file read by
	// another name (a short name, a hard link, renamed first). storeids.go.
	storeIDs storeIDs
}

// openSeen is a bait the instant path saw a program open.
type openSeen struct {
	bait string
	at   time.Time
}

func (s *server) initWatchers() {
	s.netRec.Kernel().OnStop(s.kernelStopped)
	s.baitIDs, s.notBait, s.opens = map[string]string{}, map[string]time.Time{}, map[uint32]openSeen{}
	s.recDirs, s.recBusy, s.recCount = map[string]string{}, map[string]time.Time{}, recCounts{}
	s.wave.Logf = s.log.Printf
	s.initShedWatch()
	// A bait's opener is held (its paused thread suspended) while ABA decides
	// about it; a service that died meanwhile left it held: let go of it now.
	instant.HeldRecord = filepath.Join(paths.DataDir(), "held-readers.txt")
	if n, err := instant.ResumeLeftHeld(instant.HeldRecord); err != nil {
		s.log.Printf("instant: %v", err)
	} else if n > 0 {
		s.log.Printf("instant: let go of %d thread(s) the service had held in a bait open when it stopped", n)
	}
	s.watch = &instant.Watcher{Self: uint32(os.Getpid()), OnOpen: s.onOpen, OnGhost: s.onGhost, OnBlocked: s.onBlocked, OnHeld: s.onHeld, OnUnguarded: s.onUnguarded,
		Loopback: func(path string, at time.Time, wait time.Duration) []uint32 {
			pids, _ := s.fast.loopOpeners(path, at, wait)
			return pids
		},
		OnLook: s.onLook, Suspect: s.suspect, Logf: s.log.Printf, Wave: &s.wave, OnDone: s.openDone, OnLateWake: s.onLateWake, OnGone: s.onGone, OnCapped: s.onCapped,
		OnStorm: func(pid uint32, n int) {
			s.eng.NoteEvasion(pid, fmt.Sprintf("it runs %d threads, which slows down how fast ABA can tell who opened a bait: no program needs that many", n))
		}}
	// ABA's own look at a bait (the health check's tripwire check) lets
	// its guard go at once: see instant.Watcher.Own.
	baits.OwnOpen = s.watch.Own
	s.watch.InspectAudit = winsec.EnablePrivilege(winsec.SeSecurityPrivilege) == nil
	baits.UseGuardInspection(s.watch.Inspect)
	s.admit = s.admitAudited
	// A program started with a honey host on its command line (honeystart.go).
	netrec.SetOnStartCmd(func() bool { return s.eng != nil && len(s.eng.HoneyDomains()) > 0 }, s.honeyStarted)
}

// suspect names, among the programs paused inside an open of a bait, one
// already known to be a stealer, so it's stopped before the open goes
// through: one that has been sweeping other apps' data, or a genuine browser
// created suspended going through a fake profile (code a stealer put into it).
//
// Also a program whose first bait open is being decided right now (see
// decideOpenOp): its other threads' opens are decided here too, while they're
// still paused, so they wait for that decision without getting the file.
// (Once the oplock is let go, the thread has the file and holding back the
// decision about it would stop nothing.)
//
// Whatever it names is reported while its open is still paused: marked so
// (markHeld), so decideOpenOp may make it wait.
func (s *server) suspect(path string, pids []uint32) uint32 {
	p := s.eng.SweepSuspect(path, pids)
	if p == 0 {
		p = s.eng.HostSuspect(path, pids)
	}
	if p == 0 {
		var deciding []holdKey
		for _, q := range pids {
			if k := holdKeyOf(q); s.holds.pending(k) {
				deciding = append(deciding, k)
			}
		}
		if len(deciding) != 1 {
			return 0 // none, or more than one at once: don't guess
		}
		p = deciding[0].pid
	}
	k := holdKeyOf(p)
	s.holds.markHeld(k)
	s.wave.Suspect(instant.Reader{PID: k.pid, Created: k.ct})
	return p
}

// onLateWake counts a bait guard that woke late and named its opener. When
// it woke late because the whole computer (or the service) had stopped
// between the open and its wake, it's that stall's catch-up: counted with
// the stall (config.State.AddCatchUp), and said so. Otherwise it's a late
// wake of its own (config.State.LateWakes), shown with the stalls.
func (s *server) onLateWake(path string, late time.Duration) {
	at := time.Now()
	go s.safe("late wake count", func() {
		// The heartbeat measures a stall when it runs again (every
		// stallBeat): give it the time to put the stall on record first.
		time.Sleep(2*stallBeat + time.Second)
		var with *config.Stall
		config.UpdateState(func(st *config.State) error {
			if c := st.AddCatchUp(at, late); c != nil {
				cp := *c
				with = &cp
				return nil
			}
			st.AddLateWake(config.Stall{At: at, Seconds: late.Seconds()})
			return nil
		})
		if with != nil {
			s.log.Printf("instant: %s: that guard woke late (%d ms) in the catch-up after the %.0f s stall at %s (%s): counted with that stall, not on its own",
				path, late.Milliseconds(), with.Seconds, with.At.Format("15:04:05"), stallPausedSay(with.Paused))
		}
	})
}

// openDone writes the one line about a bait open the guard handled (see
// openlog.go): who opened it, how it was judged, how long it was held.
func (s *server) openDone(d instant.Done) {
	who := "unknown"
	var names []string
	for _, pid := range d.PIDs {
		img := ""
		if pid == uint32(os.Getpid()) {
			img = "ABA's service"
		} else if p, err := procinfo.ImagePath(pid); err == nil {
			img = p
		} else if _, p := s.StartOf(pid, time.Now()); p != "" {
			img = p + " (exited)"
		} else {
			img = "(exited)"
		}
		names = append(names, fmt.Sprintf("%s (pid %d)", img, pid))
		if who == "unknown" {
			who = filepath.Base(img)
		}
	}
	by := openBy(names, d.How)
	parts := fmt.Sprintf("held %d ms", d.Held.Milliseconds())
	if d.Find > 0 {
		parts += fmt.Sprintf(" (finding who's paused %d ms, who has it open %d ms more)", d.Find.Milliseconds(), d.Holders.Milliseconds())
	}
	how := d.How
	if d.Mode != instant.Full {
		how += " (" + d.Mode.String() + ")"
	}
	s.openLine(who, fmt.Sprintf("bait open: %s by %s: %s; %s", d.Path, by, how, parts))
}

// holdOtherOpens is how long a program's other bait open waits, still
// paused inside it, for the decision about its first one (Windows gives up
// on an unanswered oplock break after about 35 s; a decision takes well
// under a second, a few on a slow PC). The bait's guard is busy meanwhile.
const holdOtherOpens = 5 * time.Second

// openHeld reports whether k's open being decided now is still paused:
// only those suspect marked (reported before the oplock was let go).
func (s *server) openHeld(k holdKey) bool { return s.holds.takeHeld(k) }

// prepare gets the process ready to protect, before anything else runs.
func (s *server) prepare() {
	// Debug: inspect and freeze any process. Backup: open a bait whatever its
	// permissions were changed to. Restore: hand planted files to their owner.
	// Tcb: mark a caught process's token, which is how "cut its internet"
	// reaches the process alone (SYSTEM has it on already; said here so it
	// never rests on that).
	for _, p := range []string{winsec.SeDebugPrivilege, "SeBackupPrivilege", "SeRestorePrivilege", "SeTcbPrivilege"} {
		if err := winsec.EnablePrivilege(p); err != nil {
			s.log.Printf("%s: %v", p, err)
		}
	}
	// Installs made by older versions let any program send the service
	// commands and said what it's for in its description: put that right.
	if changed, err := svcctl.Harden(); err != nil {
		if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) { // run in the foreground, not installed
			s.log.Printf("service permissions: %v", err)
		}
	} else if changed {
		s.log.Printf("service permissions tightened: only administrators can send it commands now")
	}
}

// guard sets which bait files are held for instant freeze (nil: let go of
// them all, e.g. while files are being removed).
func (s *server) guard(files []string) { s.watch.Sync(files) }

// guardCounts reports how many bait files are guarded right now, and how
// many should be.
func (s *server) guardCounts() (armed, want int) { return s.watch.Armed(), s.watch.Count() }

// baitsChanged is told whenever the set of bait files may have changed.
func (s *server) baitsChanged(st *config.State) { s.indexBaitFiles(st) }

// saveProgress notes how far the service has read, so a restart resumes there.
func (s *server) saveProgress() { s.saveBookmark() }

func (s *server) stopWatching() { s.watch.Stop() }

// resolve settles which bait an access without one was about (see lateAlias).
func (s *server) resolve(oa *detect.Access) bool { return s.lateAlias(oa) }

// startWatching starts listening to the Security log for bait accesses and
// hands them to the service's workers. (The oplock guards are armed by guard.)
func (s *server) startWatching(ctx context.Context) {
	// ABA's own name for the firewall, learnt now, not when cutting the
	// network (see netguard.PrepareSelf).
	if err := netguard.PrepareSelf(s.selfExe); err != nil {
		s.log.Printf("ABA's own firewall name (for its alerts to get out of an isolated PC): %v (asked again when isolating)", err)
	}
	events := make(chan string, 1024)
	go s.subscribeLoop(ctx, events)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case x := <-events:
				s.heard(ctx, x)
			}
		}
	}()
}

// heard takes one event from the Security log: if it's about a bait, on to
// the workers with it.
func (s *server) heard(ctx context.Context, x string) {
	ev, err := evtlog.Parse(x)
	if err != nil {
		return
	}
	// The file as ABA keeps it: Windows logs the name it was opened by, and
	// LOGIND~1 is "Login Data" (an 8.3 short name, any part of the path).
	// Every watch below compares long forms (baits, real stores, the
	// recorder's folders).
	longObject(ev)
	if ev.ID == 1102 {
		s.logCleared(ev.Time) // the Security log was cleared (eventlog_windows.go)
		return
	}
	oa, ok := ev.AsObjectAccess()
	if !ok {
		return
	}
	// A read through a shadow copy (a snapshot of the drive Windows keeps)
	// is a read of the file it's a copy of, on the disk the copy is of: see
	// shadow.go and unshadow.
	s.unshadow(oa)
	// An open of a real store's file, for the flight recorder: it goes there
	// and nowhere else (never to the bait path, which would take it for a
	// bait under another name and wait to find out which).
	if s.recordAudit(oa) {
		return
	}
	// Whether it's about a bait is decided on the main loop (see admitAudited),
	// not here: this runs alongside it, and would judge an access to a bait
	// added a moment ago against the list from before the reload.
	// (An access that neither reads nor deletes goes on too: the engine drops it.)
	a, _ := oa.Access()

	for _, a := range s.loopReaders(a) {
		select {
		case s.accesses <- a:
		case <-ctx.Done():
			return
		}
	}
}

// loopReaders: a read the file server made (the System process) is, when a
// program on this PC opened the same file through the PC's own share just
// before, that program's read: each such program's (loopread.go). Any
// other access is itself.
func (s *server) loopReaders(a *detect.Access) []*detect.Access {
	if a.PID != 4 {
		return []*detect.Access{a}
	}
	pids, via := s.fast.loopOpeners(a.Path, a.Time, 0)
	if len(pids) == 0 {
		return []*detect.Access{a}
	}
	s.log.Printf("%s was read by the file server (System) for pid %v, through this PC's own share %s: the read is theirs", a.Path, pids, via)
	var out []*detect.Access
	for _, pid := range pids {
		b := *a
		b.PID, b.Image, b.Created, b.User, b.UserID = pid, "", 0, "", ""
		b.Image, _ = procinfo.ImagePath(pid)
		out = append(out, &b)
	}
	return out
}

// longObject spells out the short (8.3) names in the name an event says a
// file was opened by.
func longObject(ev *evtlog.Event) {
	if n := ev.Data["ObjectName"]; strings.Contains(n, "~") {
		ev.Data["ObjectName"] = paths.LongName(n)
	}
}

// settle is how long the background check waits for Windows to log the moments before
// the freeze: the Security log delivers events a few milliseconds to about a
// second after they happen.
const settle = 1500 * time.Millisecond

// recordAudit hands an audited open in one of the flight recorder's folders
// to the recorder. It reports whether the event was one (and so dealt with).
func (s *server) recordAudit(oa *evtlog.ObjectAccess) bool {
	dir := strings.ToLower(filepath.Dir(oa.ObjectName))
	s.mu.Lock()
	_, ours := s.recDirs[dir]
	s.mu.Unlock()
	if _, bait := s.isBait(oa.ObjectName); bait {
		return false // a bait (in the same folder, or by another name) has its own rule (none inherited)
	}
	if !ours {
		p, ok := s.storeByID(oa)
		if !ok {
			return false
		}
		dir = strings.ToLower(filepath.Dir(p))
	}
	if oa.ProcessID == uint32(os.Getpid()) {
		return true // ABA's own background check comparing a copy with the real file
	}
	s.mu.Lock()
	busy := s.recCount.note(dir, oa.ProcessName, time.Now())
	s.mu.Unlock()
	if busy {
		pid, who := oa.ProcessID, oa.ProcessName
		go s.safe("recorder budget", func() {
			switch recVerdict(s.verifyLong(who, 30*time.Second)) {
			case recOff:
				s.tooBusy(dir, who)
			case recFlood:
				s.recFlooded(dir, pid, who)
			default:
				s.log.Printf("flight recorder: %s opened %s %d times within an hour, and its signature couldn't be looked at just now; the folder stays watched", who, dir, recBudget)
			}
		})
	}
	if !winsec.AccessMaskIsRead(oa.AccessMask) {
		return true
	}
	// (A read the file server made for a program on this PC, through its own
	// share: that program's. loopread.go)
	for _, a := range s.loopReaders(&detect.Access{PID: oa.ProcessID, Image: oa.ProcessName, Path: oa.ObjectName, Time: oa.Time}) {
		op := recorder.Open{At: oa.Time, Path: oa.ObjectName, PID: a.PID, Image: a.Image}
		// The event has no start time: if the process is still there and was
		// already running then, that's the one; the recorder judges the rest.
		if t, err := procinfo.StartedAt(a.PID); err == nil && !t.After(oa.Time) {
			op.Start = t
			op.PPID = procinfo.ParentPID(a.PID)
		}
		s.noteStore(op)
	}
	return true
}

// indexStores notes the stores' files' short names (for an open logged by
// one after the file is gone: LongName) and every file's and folder's
// identity (for one opened by any other name: storeByID).
func (s *server) indexStores(stores []baits.Store, now time.Time) {
	files := func() []string {
		var out []string
		for _, st := range stores {
			out = append(out, st.Resolve()...)
		}
		return out
	}
	paths.RememberShort(files()...)
	s.storeIDs.set(storeLook{
		files: files,
		dirs: func() []string {
			var out []string
			for _, st := range stores {
				out = append(out, st.Dirs()...)
			}
			return out
		},
		fileID: safefile.BaitID, dirID: safefile.DirID, nameID: anyID, changed: safefile.Changed,
		skip: func(p string) bool { _, b := s.isBait(p); return b },
	}, now)
}

// storeByID: an audited open whose name is none of the flight recorder's
// folders' may still be a real store's file, by another name: an 8.3 short
// name LongName couldn't spell out, a hard link the person's account made
// in another folder, a folder link into "User Data", the file or its folder
// renamed first (Windows' audit rule moves with the file, so the read is
// logged by the new name). Its identity says (storeids.go); the event is
// then about the real file, and the name used is kept as the alias. Only
// audited files get here (hardly any on a PC have ABA's rule but baits and
// the stores), and a name found to be none of them isn't asked about again
// for a moment, so this costs nothing on the usual open. Asked the safe way
// (attributes only, through no link to anywhere but a local folder) and
// within storeIDWait: the event loop doesn't wait longer.
func (s *server) storeByID(oa *evtlog.ObjectAccess) (string, bool) {
	if len(oa.ObjectName) < 3 || oa.ProcessID == uint32(os.Getpid()) {
		return "", false
	}
	type res struct {
		p  string
		ok bool
	}
	name := oa.ObjectName
	r, skip := once("store|"+strings.ToLower(name), storeIDWait, func() res {
		p, ok := s.storeIDs.which(name, time.Now())
		return res{p, ok}
	})
	if skip != "" || !r.ok || paths.Same(r.p, name) {
		return "", false
	}
	s.log.Printf("flight recorder: %s (pid %d) opened %s by another name: %s", oa.ProcessName, oa.ProcessID, r.p, name)
	oa.Alias, oa.ObjectName = name, r.p
	return r.p, true
}

// storeIDWait bounds storeByID's look (a miss may take every store file's
// identity again: storeIDsFresh).
const storeIDWait = time.Second

// anyID is the identity of the file or folder at p (safefile.BaitID's
// reach).
func anyID(p string) (string, bool) {
	if id, ok := safefile.BaitID(p); ok {
		return id, true
	}
	return safefile.DirID(p)
}

// isBait is the engine's IsBait (no engine yet: nothing is).
func (s *server) isBait(p string) (string, bool) {
	if s.eng == nil {
		return "", false
	}
	return s.eng.IsBait(p)
}

// tooBusy stops auditing a folder that logged recBudget opens within an hour,
// and says so in what the recorder knows about its store.
func (s *server) tooBusy(dir, who string) {
	s.recMu.Lock()
	defer s.recMu.Unlock()
	s.mu.Lock()
	path, u := s.recDirs[dir], s.recOwners[dir]
	if path == "" || u.SID == "" {
		s.mu.Unlock()
		return
	}
	s.recBusy[dir] = time.Now()
	delete(s.recDirs, dir)
	delete(s.recOwners, dir)
	s.mu.Unlock()
	if err := baits.OnHeldDir(u, path, winsec.ClearRecorderAudit); err != nil {
		s.log.Printf("flight recorder: taking the audit rule off %s: %v", path, err)
	}
	s.log.Printf("flight recorder: %s logged %d opens within an hour (by %s, among others); not watched for a day", path, recBudget, who)
	for _, st := range s.rec.Stores() {
		if paths.Under(path, st.Root) || paths.Same(path, st.Root) {
			s.rec.NotWatching(st.ID, time.Now(), "Windows was logging too many opens of it ("+filepath.Base(who)+" opens it all the time), so ABA stopped watching "+path+" for a day, to keep the Security log for the baits")
		}
	}
}

// recFlooded: a program nothing vouches for opened a real store's folder
// recBudget times within an hour. The folder stays watched (a program like
// that switching the watch off would blind ABA exactly where it matters);
// the program is marked, so a bait it touches is a catch whatever it is
// otherwise, and the person is told, once a day per program.
func (s *server) recFlooded(dir string, pid uint32, who string) {
	s.mu.Lock()
	path := s.recDirs[dir]
	if s.recFlood == nil {
		s.recFlood = map[string]time.Time{}
	}
	key := strings.ToLower(who)
	last, told := s.recFlood[key]
	if !told || time.Since(last) > 24*time.Hour {
		s.recFlood[key] = time.Now()
	}
	s.mu.Unlock()
	if path == "" {
		path = dir
	}
	why := fmt.Sprintf("it opened files in %s, where an app keeps its passwords or sessions, %d times within an hour: no program nothing vouches for has a reason to", path, recBudget)
	s.eng.NoteEvasion(pid, why)
	s.log.Printf("flight recorder: %s (pid %d), which nothing vouches for, opened %s %d times within an hour; still watched, and the program is marked", who, pid, path, recBudget)
	if told && time.Since(last) <= 24*time.Hour {
		return
	}
	s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "A program keeps opening where an app keeps your passwords",
		fmt.Sprintf("%s (pid %d) opened files in %s %d times within an hour. Nothing vouches for it (it isn't signed). ABA keeps watching the folder, and if this program touches a bait it's stopped at once. If you don't know it, look at it.", who, pid, path, recBudget), nil)
}

// watchStores puts the flight recorder's audit rule on every folder the real
// stores' files are in (see winsec.SetRecorderAudit), takes it off folders
// that are no longer one, and checks the rest still have it. A rule found
// gone, or a new folder, means opens since the last check may have been
// missed. What's armed is on record, for uninstalling.
func (s *server) watchStores(stores []baits.Store) (why, gap map[string]string) {
	s.mu.Lock()
	cfg, prev, busy := s.cfg, s.recDirs, maps.Clone(s.recBusy)
	s.mu.Unlock()
	state, err := config.LoadState()
	now := time.Now()
	if err != nil || state == nil || cfg == nil {
		why = map[string]string{}
		for _, store := range stores {
			why[store.ID] = "ABA couldn't check the protected accounts for this folder"
		}
		s.log.Printf("flight recorder: couldn't load audit rule ownership: %v", err)
		s.mu.Lock()
		s.recDirs, s.recOwners = nil, nil
		s.mu.Unlock()
		s.indexStores(nil, now)
		return why, nil
	}
	ops := recorderAuditOps{
		hold: baits.OnHeldDir, has: winsec.HasRecorderAudit, set: winsec.SetRecorderAudit,
		clear: winsec.ClearRecorderAudit, update: config.UpdateState, logf: s.log.Printf,
	}
	armed, owners, why, gap := ops.reconcile(cfg, state, stores, prev, busy, now)
	s.mu.Lock()
	s.recDirs, s.recOwners = armed, owners
	s.mu.Unlock()
	s.indexStores(stores, now)
	return why, gap
}

// admitAudited says whether an audited access is about a bait, and names the
// bait when the program reached it under another name. It is the service's
// admit: the main loop calls it, after any reload that came first.
func (s *server) admitAudited(a *detect.Access) bool {
	if _, isBait := s.eng.IsBait(a.Path); isBait {
		return true
	}
	if s.unshadowBait(a) {
		return true
	}
	bait, gone := s.baitFor(a.Path)
	switch {
	case bait != "":
		s.log.Printf("bait %s was opened under another name: %s", bait, a.Path)
		a.Alias, a.Path = a.Path, bait
	case gone && a.Op == detect.OpRead:
		a.Alias, a.Path = a.Path, "" // resolved by its worker: see lateAlias
	default:
		return false
	}
	return true
}

// indexBaitFiles notes each bait file's identity on disk, so a bait opened
// under another name (a hard link) is still recognised: see baitFor.
//
// A bait file that was moved away (to the Recycle Bin, another folder) keeps
// its identity, and its audit rule: it's still recognised when it's read
// there, after the bait is put back in its place. Those identities are kept
// as long as the bait is on record (and in state: FormerFileIDs, so they
// outlive a restart).
func (s *server) indexBaitFiles(st *config.State) {
	ids := map[string]string{}
	live := map[string]bool{}
	for _, bs := range st.Baits {
		if bs.Status == "retired" {
			continue
		}
		for _, f := range bs.Files {
			if !f.Audit {
				continue
			}
			live[strings.ToLower(f.Path)] = true
			// (Its identity through no link; else through links to other
			// local folders on the way (a profile moved by a junction), and
			// then only if the file there is the one ABA wrote, as far as its
			// size and backdated time say: a folder linked to one holding a
			// hard link to something else mustn't make that a bait. Never
			// through a link in the bait's own place.)
			if id, ok := baitFileID(f); ok {
				ids[id] = f.Path
			}
		}
	}
	s.mu.Lock()
	keep := func(id, p string) {
		if _, taken := ids[id]; !taken && live[strings.ToLower(p)] && len(ids) < 4096 {
			ids[id] = p
		}
	}
	for id, p := range st.FormerFileIDs {
		keep(id, p)
	}
	for id, p := range s.baitIDs {
		keep(id, p)
	}
	s.baitIDs, s.notBait = ids, map[string]time.Time{}
	s.mu.Unlock()
	// (a bait deleted by its short name: logged by that name, the file gone; LongName)
	var files []string
	for p := range live {
		files = append(files, p)
	}
	paths.RememberShort(files...)
}

// baitFileID is the identity of the bait file f (see indexBaitFiles).
func baitFileID(f config.BaitFile) (string, bool) {
	if id, ok := safefile.ID(f.Path); ok {
		return id, true
	}
	a, ok := safefile.FileAttrs(f.Path)
	if !ok || a.Size != f.Size || f.ModTime.IsZero() || a.Written.Unix() != f.ModTime.Unix() {
		return "", false
	}
	return a.ID, true
}

// formerCopies are where the files that were bait path before went (see
// indexBaitFiles): every identity on record for path that isn't the file
// there now.
func (s *server) formerCopies(path string) []formerCopy {
	cur, ok := safefile.ID(path) // (see indexBaitFiles)
	if !ok {
		cur, _ = safefile.BaitID(path)
	}
	s.mu.Lock()
	var ids []string
	for id, p := range s.baitIDs {
		if id != cur && strings.EqualFold(p, path) {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	var out []formerCopy
	for _, id := range ids {
		where, exists, err := paths.WhereIs(id, path)
		if err != nil {
			s.log.Printf("bait %s: where its former file went: %v", path, err)
			exists, where = true, "(somewhere ABA couldn't look)"
		}
		out = append(out, formerCopy{id: id, where: where, exists: exists})
	}
	return out
}

// baitFor recognises a bait behind an audited path that isn't a bait's own.
//
// Windows logs the name a file was opened by. A hard link is a second name
// for the same file: anything running as you can make one to a bait, read the
// bait through it, and the event shows a path ABA has never heard of. The
// audit rule and the file are the same though, so the file's identity gives
// it away. (Hardly anything else on a PC has audit rules, so this runs rarely.)
//
// gone reports that there's no file at path (any more): see lateAlias.
func (s *server) baitFor(path string) (bait string, gone bool) {
	key := strings.ToLower(path)
	s.mu.Lock()
	if t, ok := s.notBait[key]; ok && time.Since(t) < time.Minute {
		s.mu.Unlock()
		return "", false
	}
	n := len(s.baitIDs)
	s.mu.Unlock()
	if n == 0 || len(path) < 3 {
		return "", false
	}
	// (The path is whatever the opener named: its identity is asked the
	// safe way, through no link and nothing on another computer, and not
	// for long: this runs on the event loop.)
	st, skip := statWithin(path, baitStatWait)
	id := st.ID
	switch {
	case skip == safefile.SkipGone:
		return "", true
	case skip != "":
		return "", false // (reached through a link, held, not local, too slow: not taken for a bait)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if bait := s.baitIDs[id]; bait != "" {
		return bait, false
	}
	if len(s.notBait) > 4096 {
		s.notBait = map[string]time.Time{}
	}
	s.notBait[key] = time.Now()
	return "", false
}

// sawOpen notes that the instant path saw pid open a bait.
func (s *server) sawOpen(pid uint32, bait string) {
	s.mu.Lock()
	for p, o := range s.opens {
		if time.Since(o.at) > time.Minute {
			delete(s.opens, p)
		}
	}
	s.opens[pid] = openSeen{bait: bait, at: time.Now()}
	s.mu.Unlock()
}

// lateAlias handles an audit event for a file that no longer exists.
//
// The second name a stealer gives a bait (see baitFor) can be deleted again
// right after the read, before the event gets here: then there's no file left
// to identify. But the read itself went through the bait's oplock, so the
// instant path saw that same program open that bait a moment earlier. An
// audited read by it, under a name that has since vanished, is that read.
func (s *server) lateAlias(oa *detect.Access) bool {
	for i := 0; i < 8; i++ { // the instant path may be a moment behind the event
		s.mu.Lock()
		o, ok := s.opens[oa.PID]
		s.mu.Unlock()
		if ok && time.Since(o.at) < 10*time.Second {
			s.log.Printf("bait %s was read under a name that's gone again: %s", o.bait, oa.Alias)
			oa.Path = o.bait
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (s *server) subscribeLoop(ctx context.Context, out chan<- string) {
	for ctx.Err() == nil {
		st, _ := config.LoadState()
		bm := ""
		if st != nil {
			bm = st.Bookmark
		}
		sub, err := evtlog.Subscribe("Security", securityQuery, bm)
		if err != nil {
			s.log.Printf("subscribe: %v (retrying)", err)
			// (Stopped from outside: started again, and said: eventlog_windows.go.)
			if s.eventLogCheck(err) {
				sleep(ctx, time.Second)
				continue
			}
			sleep(ctx, 5*time.Second)
			continue
		}
		s.eventLogBack()
		s.mu.Lock()
		s.sub = sub
		s.mu.Unlock()
		s.log.Printf("watching Security log for bait access (resume=%v)", bm != "")
		s.once1.Do(func() { close(s.listening) })
		select {
		case <-s.ready:
			s.checkSoon(time.Second) // recovered after the initial wait
		default:
		}
		err = sub.Run(ctx, func(x string) {
			select {
			case out <- x:
			case <-ctx.Done():
			}
		})
		s.saveBookmark()
		s.mu.Lock()
		s.sub = nil
		s.mu.Unlock()
		sub.Close()
		if ctx.Err() == nil {
			s.log.Printf("subscription ended: %v (resubscribing)", err)
			s.eventLogCheck(err)
			s.checkSoon(3 * time.Second)
			sleep(ctx, 2*time.Second)
		}
	}
}

func (s *server) saveBookmark() {
	s.mu.Lock()
	sub := s.sub
	s.mu.Unlock()
	if sub == nil {
		return
	}
	bm := sub.BookmarkXML()
	config.UpdateState(func(st *config.State) error {
		if bm != "" && strings.Contains(bm, "RecordId") {
			st.Bookmark = bm
		}
		st.Heartbeat = time.Now()
		return nil
	})
}

// detectionHealth checks what Windows needs switched on for bait reads to be
// noticed at all: the system audit policy.
func (s *server) detectionHealth(startup bool, add func(name string, ok bool, detail string, lasting ...string)) {
	if err := s.auditOn(startup); err != nil {
		add("File auditing", false, err.Error())
	} else {
		add("File auditing", true, "on")
	}
}

// auditOn turns Windows file auditing back on if something switched it off
// (and says so, unless the service is only starting).
func (s *server) auditOn(startup bool) error {
	changed, err := winsec.EnsureFileSystemAudit()
	if err != nil {
		return err
	}
	if changed && !startup {
		s.log.Printf("file auditing was switched off: turned back on")
		s.eng.SystemAlert(alerts.KindAuditDisabled, config.TierWarn, "File auditing was switched off",
			"Something turned off Windows file auditing, which blinds ABA. It has been turned back on. Malware with admin rights does this; so do some 'optimizer' tools.", nil)
	}
	return nil
}

// watchAudit keeps file auditing on between health checks.
func (s *server) watchAudit(done <-chan struct{}) {
	pollWhile(done, auditEvery, nil, func() bool {
		if flags, err := winsec.FileSystemAudit(); err == nil && flags&winsec.AuditSuccess == 0 {
			s.auditOn(false)
		}
		return true
	})
}

// linkCheck: in the health check, whether another program registered its own
// handler for the link ABA's notification buttons open. Shown notifications
// already leave their buttons out while it's there (notify.lookHere); this
// tells the person, once a change, since only a program running as them puts
// one there. Nothing is deleted (see notify.LinkTakenOver).
func (s *server) linkCheck() {
	who := strings.Join(notify.LinkTakenOver(), ", ")
	if who == s.linkSaid {
		return
	}
	s.linkSaid = who
	if who == "" {
		s.log.Printf("ABA's notification buttons are ABA's again")
		return
	}
	s.log.Printf("another program registered its own handler for ABA's notification buttons (%s): buttons left out", who)
	s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "Another program tried to take over ABA's notification buttons",
		"A program running as you registered itself to receive the clicks on ABA's notification buttons. ABA's notifications "+
			"now come without buttons; open ABA's app to answer an alert. If an admin prompt appears that you didn't start "+
			"in ABA's app, say No.", nil)
}

// onOpen gets the program(s) that just opened a bait, identified precisely by
// package instant. Freeze what deserves it; the alert is raised asynchronously.
func (s *server) onOpen(path string, at time.Time, intent instant.Intent, pids []uint32) {
	for _, pid := range pids {
		s.sawOpen(pid, path)
		if _, refuse := s.decideOpenFull(path, opOf(intent), at, pid); refuse {
			s.refuseOpen(path, pid)
		}
	}
}

// refuseOpen: a coding agent's search outside a project opened the trap
// file at path (engine.RefusesOpen). Its thread is still held in the open
// (see package instant): a search program was ended already; the agent's
// own process has its handle to the bait closed (NUL in its place) before
// it goes on, so it reads nothing of it, and runs on.
func (s *server) refuseOpen(path string, pid uint32) {
	if procinfo.Exited(pid) {
		return // (the search program, ended already)
	}
	tk, err := procinfo.CloseFiles(pid, func(f procinfo.FileHandle) bool { return f.Name != "" && paths.Same(f.Name, path) })
	s.log.Printf("instant: %s: a coding agent's search outside a project (pid %d): closed %d handle(s) of it (%d with NUL in place; err %v)", path, pid, tk.Closed, tk.StandIns, err)
	if tk.Closed > 0 {
		s.eng.NoteRefused(pid)
	}
}

// onGone gets a reader the guard named that had exited before it was handed
// over, with who it was, read while it was paused (package instant): handed
// on as a reader that quit, the way the event log's handlers take one, with
// its program and start time, so its judgement (and what started it) runs at
// once, not when Windows' own word of the read comes. Never "unknown".
func (s *server) onGone(g instant.Gone) {
	s.sawOpen(g.PID, g.Path)
	s.reportUnfrozen(&detect.Access{PID: g.PID, Path: g.Path, Op: opOf(g.Intent), Time: g.At, Created: g.Created, Image: g.Image})
}

// onLook gets the program that opened a bait only to look at it (its
// permissions), when it's one that reads right after that (see package
// instant, and engine's DecideLookWhy): frozen if that read's verdict is
// critical, the way a read is.
func (s *server) onLook(path string, at time.Time, pids []uint32) {
	for _, pid := range pids {
		ok, why := s.eng.DecideLookWhy(pid, path)
		if !ok {
			continue // (most looks: nothing to log)
		}
		s.sawOpen(pid, path)
		s.freezeOpener(path, detect.OpRead, at, pid, why)
	}
}

// opOf is what an open's intent means to the engine.
func opOf(i instant.Intent) detect.Op {
	switch i {
	case instant.Write:
		return detect.OpWrite
	case instant.Delete:
		return detect.OpDelete
	}
	return detect.OpRead
}

const ghostWhy = "it opened the bait in a way that keeps Windows from pausing it, which only makes sense to slip past instant freeze"

// onGhost gets programs that opened a bait while refusing to be paused (see
// package instant). That's evasion in itself: marked, then decided like any
// opener. One that isn't frozen here (alert-only setup, a service) still gets
// an alert, even if it never goes on to read: it may only have been probing
// for which files are guarded.
func (s *server) onGhost(path string, at time.Time, intent instant.Intent, pids []uint32, ahead bool) {
	for _, pid := range pids {
		s.sawOpen(pid, path)
		if intent != instant.Read {
			// An open to change or delete the bait that wasn't paused: backup
			// and sync tools open files that way too, so it's no sign of
			// evasion. It's decided like any opener; if it's let through, the
			// event log reports what it does.
			s.decideOpenOp(path, opOf(intent), at, pid)
			continue
		}
		s.eng.NoteEvasion(pid, ghostWhy)
		if s.decideOpen(path, at, pid) {
			continue
		}
		pid := pid
		go s.safe("ghost open alert", func() {
			s.eng.HandleAccess(&detect.Access{PID: pid, Path: path, Op: detect.OpRead, Time: at})
		})
	}
}

// onHeld: programs keep a bait open a moment after it was read (pids;
// 4: the file server). ABA takes the bait back from a program it froze
// for that bait, and from the file server (heldbait.go). Only for a bait.
func (s *server) onHeld(path string, pids []uint32, shareSeen bool) bool {
	if _, ok := s.isBait(path); !ok {
		return false
	}
	st, _ := config.LoadState()
	id, idOK := safefile.BaitID(path)
	took := false
	var holders []heldBy
	alertBaits := func(aid string) []string {
		a, err := alerts.Load(aid)
		if err != nil || a == nil {
			return nil
		}
		var out []string
		for _, b := range a.Baits {
			out = append(out, b.Path)
		}
		return out
	}
	server := shareSeen || slices.Contains(pids, 4)
	for _, pid := range pids {
		if pid == 4 {
			continue
		}
		ct, _ := procinfo.CreateTime(pid)
		_, frozen := frozenFor(st, pid, ct, path, alertBaits, paths.Same)
		holders = append(holders, heldBy{pid: pid, frozen: frozen})
	}
	if server && st != nil {
		// A program reading it through this PC's own share holds it by
		// the share's name (\\localhost\C$\…), and the file server holds
		// the file for it: the programs ABA froze for this bait are asked
		// too, and their handle closed first (closing only the server's
		// open, the test saw the reader's handle go on reading).
		for _, f := range st.Frozen {
			if slices.ContainsFunc(holders, func(h heldBy) bool { return h.pid == f.PID }) {
				continue
			}
			if ct, _ := procinfo.CreateTime(f.PID); ct != f.CreateTime {
				continue
			}
			if _, frozen := frozenFor(st, f.PID, f.CreateTime, path, alertBaits, paths.Same); frozen {
				holders = append(holders, heldBy{pid: f.PID, frozen: true})
			}
		}
	}
	hosts := loopback.Current()
	local := func(n string) (string, bool) { l, _, ok := hosts.Local(n); return l, ok }
	for _, pid := range takeBack(holders) {
		tk, err := procinfo.CloseFiles(pid, func(f procinfo.FileHandle) bool {
			return isBaitHandle(f.Name, f.ID, path, id, idOK, local, paths.Same)
		})
		s.log.Printf("instant: %s: closed %d open handle(s) of it in pid %d, which ABA froze for it (%d with a stand-in to NUL in its place; err %v)", path, tk.Closed, pid, tk.StandIns, err)
		if tk.Closed == 0 {
			for i, f := range tk.Files {
				if i == 8 {
					s.log.Printf("instant:   … and %d more", len(tk.Files)-i)
					break
				}
				s.log.Printf("instant:   pid %d: %v", pid, f)
			}
		}
		took = took || tk.Closed > 0
	}
	if server {
		took = s.takeFromServer(path, st, alertBaits) || took
	}
	return took
}

// takeFromServer closes the file server's opens of the bait at path, and
// says whose they were: in the catch's log line when ABA caught a read of
// that bait from this PC, otherwise in an alert of its own.
func (s *server) takeFromServer(path string, st *config.State, alertBaits func(string) []string) bool {
	opens, err := loopback.ServerOpens(path)
	if err != nil {
		s.log.Printf("instant: %s is held open by the file server; its list of open files couldn't be read: %v", path, err)
		return false
	}
	hs := loopback.Holders(path, opens, loopback.Sessions(), loopback.Current(), paths.Same)
	if len(hs) == 0 {
		return false
	}
	caught := ""
	if st != nil {
		for _, f := range st.Frozen {
			if f.PID <= 4 || f.CreateTime == 0 {
				continue
			}
			ct, err := procinfo.CreateTime(f.PID)
			if err != nil || ct != f.CreateTime {
				continue
			}
			if aid, ok := frozenFor(st, f.PID, ct, path, alertBaits, paths.Same); ok {
				caught = aid
				break
			}
		}
	}
	c := decideShare(hs, caught)
	check := recheckShare(path, hs, loopback.ServerOpens, loopback.CloseServerOpen, paths.Same)
	closed := check.closed
	s.log.Printf("instant: %s: shared file check after close: verified=%t original=%d new=%d err=%v", path, check.verified, check.stillOpen, check.newOpen, check.err)
	switch {
	case c.fold != "":
		s.log.Printf("instant: %s: the file server kept it open for the reader ABA caught through this %s's own share (alert %s, %s): closed %d server open(s); checking the guard", path, platform.PC, alerts.ShortID(c.fold), shareWho(hs), closed)
	case c.alert && s.once("share|"+strings.ToLower(path)+"|"+c.who, time.Minute):
		name := filepath.Base(path)
		if bid, ok := s.eng.IsBait(path); ok && st != nil && st.Baits[bid] != nil {
			name = st.Baits[bid].Name
		}
		s.log.Printf("instant: %s: the file server had it open for %s, and no catch covers it: closed %d open(s); alert", path, c.who, closed)
		summary := shareSummary(c, hs, check)
		s.eng.SystemAlertWith(alerts.KindRead, config.TierCritical, "A bait was opened through a network share: "+name, summary,
			[]alerts.BaitHit{{Name: name, Path: path, Access: "read", Time: time.Now()}},
			func(a *alerts.Alert) { a.Share = shareOf(hs, shareRecovery(c, check)) })
	}
	return closed > 0
}

// onBlocked: some program keeps a bait open, so it can't be guarded.
func (s *server) onBlocked(path string, pids []uint32) {
	st, _ := config.LoadState()
	var hs []blockedHolder
	for _, pid := range pids {
		ct, _ := procinfo.CreateTime(pid)
		h := blockedHolder{pid: pid}
		if st != nil {
			for _, f := range st.Frozen {
				h.frozen = h.frozen || (f.PID == pid && f.CreateTime == ct)
			}
		}
		if pid > 4 {
			h.image, _ = procinfo.ImagePath(pid)
			h.windows = !h.frozen && s.eng.WindowsFront(h.image)
		}
		hs = append(hs, h)
	}
	who, stuck, quiet, server := sortBlocked(hs)
	if len(quiet) > 0 {
		s.log.Printf("instant: %s is held open by Windows' own %s (the search indexer reading it, say): no alert; guarded again once it lets go", path, strings.Join(quiet, ", "))
	}
	if len(pids) == 0 {
		// No program has a handle on it, and still it can't be guarded:
		// Windows itself or a driver has it open (another security
		// program's scan, say). (A view of it mapped into a program's
		// memory isn't it: the real-Windows test saw the guard go on with
		// one.) Said in the log only: no program to name or end.
		s.log.Printf("instant: %s can't be guarded, and no program has it open by a handle (Windows itself or a driver has it); until it lets go, a read of it is heard through the event log", path)
		return
	}
	if len(who) == 0 {
		if len(stuck) > 0 && s.once("blocked-frozen|"+strings.ToLower(path), time.Hour) {
			name := filepath.Base(path)
			if id, ok := s.eng.IsBait(path); ok && st != nil && st.Baits[id] != nil {
				name = st.Baits[id].Name
			}
			s.log.Printf("instant: %s can't be guarded again: %v, frozen by ABA, still has it open and it couldn't be taken back; until that ends, another read of it is heard only through the event log", path, stuck)
			s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "A bait can't be guarded again: "+name,
				strings.Join(stuck, ", ")+", probably what ABA froze when it read this bait, still has it open, and ABA couldn't take it back (Windows refused to close it). Until it's ended, another program reading this bait is caught through Windows' event log a second or two later, not at once, and a read through a network share isn't caught at all. Ending it (Kill on its alert) puts the guard back.",
				[]alerts.BaitHit{{Name: name, Path: path, Access: "held open", Time: time.Now()}})
		}
		return
	}
	if s.tookProfile(path, st) {
		// The real browser made that fake profile's folder its own (for a
		// profile you added) and has its files open: nothing's wrong, and the
		// fake profile is moved (see moveProfiles).
		s.log.Printf("instant: %s is held open by the browser that made its folder a profile: moving the fake profile", path)
		go s.safe("move fake profile", func() {
			s.mu.Lock()
			cfg := s.cfg
			s.mu.Unlock()
			if cfg != nil {
				s.moveCrowdedProfiles(cfg)
			}
		})
		return
	}
	if s.retiringFor(path, pids) {
		// The real app moved into this decoy and has its files open: the
		// decoy goes once it has closed (see RetireDecoy).
		s.log.Printf("instant: %s is held open by its real app; the decoy goes once the app has closed", path)
		return
	}
	if !s.once("blocked|"+strings.ToLower(path), time.Hour) {
		return
	}
	name := filepath.Base(path)
	if id, ok := s.eng.IsBait(path); ok && st != nil && st.Baits[id] != nil {
		name = st.Baits[id].Name
	}
	// (Windows' event log has no line for a read through a share: never
	// promised for one)
	later := " Reading it is still caught through Windows' event log, a moment later."
	if server {
		later = " A read through a network share isn't in Windows' event log either, so while it's held, reading it that way isn't caught."
	}
	s.eng.SystemAlert(alerts.KindTamper, config.TierWarn, "A bait is being held open: "+name,
		strings.Join(who, ", ")+" keeps this bait open, so ABA can't guard it for instant freeze."+later+" Holding a bait open like this is one way to weaken ABA.",
		[]alerts.BaitHit{{Name: name, Path: path, Access: "held open", Time: time.Now()}})
}

// detach lets a program this service starts outlive it, in the background.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
}

// File auditing can be enabled even when no subscription is receiving events.
func (s *server) watchHealth(add func(name string, ok bool, detail string, lasting ...string)) {
	s.mu.Lock()
	listening := s.sub != nil
	s.mu.Unlock()
	if since, _ := s.logDown.get(); !since.IsZero() {
		// (One fixed sentence: the app says it in your language. When is in
		// the service log and the alert.)
		add("Watching baits", false, "the bait watch is down: something stopped Windows' Event Log, and ABA is starting it again. Until it's back, only ABA's instant guard and fast watch see a program open a bait")
		return
	}
	if !listening {
		add("Watching baits", false, "ABA isn't receiving Security log events. It will retry automatically.")
	}
	// The system's own process events (what a caught program started is
	// checked against them): said when they aren't read, and why.
	if rec := s.startRecord(); rec != nil && rec.Status().Running {
		if why := rec.Kernel().Off(); why != "" {
			add("Process check", false, processCheckWords(why), "process-check", config.StateOf(why))
		} else if rec.Kernel().Unchecked() {
			add("Process check", true, processUnchecked)
		}
	}
}

// isolate cuts the PC off (netguard.Isolate), saying so when ABA's own
// alerts couldn't be let out.
func (s *server) isolate() error {
	err := netguard.Isolate(s.selfExe)
	if e := netguard.SelfPermitted(); err == nil && e != nil {
		s.log.Printf("isolated, but without ABA's own exception (%v): notifications cannot be sent until the network is back", e)
	}
	return err
}

// baitPathID is the identity of the bait at path: through no link, else
// the one indexBaitFiles recorded for it (checked against what ABA wrote).
func (s *server) baitPathID(path string) (string, bool) {
	if id, ok := safefile.ID(path); ok {
		return id, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, p := range s.baitIDs {
		if strings.EqualFold(p, path) {
			return id, true
		}
	}
	return "", false
}

// mayPlantWaiting: the baits Windows refused at setup (issue #116) are
// tried again at every health check, unless Controlled folder access still
// blocks the service: each try would only be refused again, with a "blocked"
// notification from Windows Security every 5 minutes.
func (s *server) mayPlantWaiting() bool { return !baits.FolderAccessBlocks(baits.ServiceExe()) }

// waitingHealth is the "Baits waiting" check's verdict and why (see
// baits.WaitingWhy): not OK when the person can do something about it.
// waitingState is the lasting state behind baits waiting that aren't OK
// (config/known.go): Controlled folder access, or a folder not there.
func waitingState(ok bool) string {
	switch {
	case ok:
		return ""
	case baits.FolderAccessBlocks(baits.ServiceExe()):
		return "cfa"
	}
	return "no-folder"
}

func (s *server) waitingHealth(cfg *config.Config, st *config.State) (bool, string) {
	why, fix := baits.WaitingWhy(st, cfg.User)
	if fix != "" {
		return false, why + ". " + fix
	}
	return true, why
}

// securityQuery is what the service reads from the Security log: bait
// reads (4663), and the admin prompt traps' events. Refused handle
// requests (4656 with the "Audit Failure" keyword) are only those the
// look-alike folder logs: nothing else ABA makes logs failures.
const securityQuery = "*[System[EventID=1102 or EventID=4663 or EventID=4657 or EventID=4698 or EventID=4699 or (EventID=4656 and band(Keywords,4503599627370496))]]"

// processUnchecked is the Home line for a record of program starts that
// runs, but where Windows won't say whether it still gets them.
const processUnchecked = "running; whether it still gets program starts cannot be checked on this Windows"

// processCheckWords is the Home line for the kernel's process events not
// read, by why (netrec's few fixed reasons), each sentence whole so the
// app has it in every language.
func processCheckWords(why string) string {
	switch why {
	case "Windows' limit of such recordings is reached (other tools, such as performance or security tools, use them all)":
		return "not running: Windows' limit of such recordings is reached (other tools, such as performance or security tools, use them all). After a catch, programs it started earlier are named, not frozen. ABA keeps trying"
	case "Windows refused it":
		return "not running: Windows refused it. After a catch, programs it started earlier are named, not frozen. ABA keeps trying"
	case "another recording has its name":
		return "not running: another recording has its name. After a catch, programs it started earlier are named, not frozen. ABA keeps trying"
	case "something stopped it":
		return "not running: something stopped it. After a catch, programs it started earlier are named, not frozen. ABA keeps trying"
	case "it stopped":
		return "not running: it stopped. After a catch, programs it started earlier are named, not frozen. ABA keeps trying"
	}
	return "not running: it couldn't start. After a catch, programs it started earlier are named, not frozen. ABA keeps trying"
}
