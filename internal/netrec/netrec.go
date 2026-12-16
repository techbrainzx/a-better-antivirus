// Package netrec is ABA's network record: a small note, kept in memory, of
// which programs sent something over the network, where to, when and roughly
// how much.
//
// The network record can answer "did anything leave this PC before ABA
// froze it?". That answer is only worth something if the record was running
// the whole time that matters and lost nothing, so it keeps track of that
// too: when it began, and every moment it may have missed something.
//
// What it keeps is bounded: per process, the addresses it sent to (at most
// maxDests, the rest counted together), a few bursts of sending per address,
// and its parent, so what a program started is found too. Processes are
// forgotten a while after they exit (keepExited).
//
// How sends are noticed is up to each operating system's watcher (Windows'
// own event tracing, in watch_windows.go); they all report here.
package netrec

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Limits on what's kept.
const (
	maxDests    = 64          // addresses kept per process; sends to more are counted together
	maxBursts   = 8           // bursts kept per address; older ones are merged into one
	burstGap    = time.Second // sends to one address this far apart start a new burst
	maxProcs    = 20000       // processes kept at most (most never send anything)
	keepExited  = 3 * time.Hour
	maxNames    = 4096 // DNS answers kept for naming addresses
	maxProcName = 32   // per process
	// exitSlack: what a process sent is still flushed out by the system a
	// moment after it exits.
	exitSlack = 2 * time.Second
	// sameStart is how far apart two reports of one start time may be.
	sameStart = time.Second
)

// Lapse is a stretch of time the record may have missed sends in.
type Lapse struct {
	From, To time.Time
	Why      string
}

type burst struct {
	from, to time.Time
	bytes    int64
}

// lookup is a name a process looked up, and when.
type lookup struct {
	name string
	at   time.Time
}

// maxLookups is how many names are kept per address of one process.
const maxLookups = 4

type dest struct {
	addr        netip.AddrPort // the zero AddrPort: "other addresses" (more than maxDests)
	udp         bool
	first, last time.Time
	bytes       int64
	sends       int
	conns       int
	bursts      []burst
	older       *burst // the bursts merged to stay within maxBursts
}

type proc struct {
	pid, ppid   uint32
	start, exit time.Time // start zero: unknown (the record never heard it start)
	image       string    // its program's file name
	// path is its program's full path ("" if the record wasn't told it),
	// so a program that has exited can still be named, and its file
	// checked, by what it started (see Lineage).
	path string
	// forked: image and path are its parent's, as it was forked (a
	// program's own, from an exec report or a look at it, replace them).
	forked bool
	// seq and parentSeq are the numbers Windows gives each process it
	// starts, never given twice until it restarts (0: not known): they tie
	// a process to its parent where a PID alone can't.
	seq, parentSeq uint64
	// creator is the process that made it, as Windows' start report says
	// (the process the report came from), where that differs or not from
	// the parent it was given (ppid: any program may name another one as
	// its new process's parent; see origin.go). 0: not known (it was
	// already running when the record began, or the system doesn't say).
	creator uint32
	// reported: a start report (StartedFrom) was heard for it, at
	// reportAt (the report's own time, set by the system as it's written;
	// zero: not given). The first report heard stands: a later one that
	// names another parent or maker never replaces it (contested is set
	// instead, and what the record says of it is unconfirmed: see
	// Contested).
	reported  bool
	reportAt  time.Time
	contested bool
	// unseen: it ran a program the record couldn't see (it had ended
	// before ABA looked: ExecUnseen), and no file it ran has named it
	// since (ExecFile). image and path are then "", never what it ran
	// before; comm is the short name it gave itself, a hint only.
	unseen bool
	comm   string
	prev   string // (unseen: the program it ran before, never this exec's)
	// heard is how many files of its unseen exec named it (ranFile), and
	// script whether the first was a script; mixed: more were heard than
	// one exec opens, so which ran can't be told (it stays unseen).
	heard         uint8
	script, mixed bool
	// execAt is when it last ran a program, as its exec report said (zero:
	// none heard).
	execAt time.Time
	// started is what it was as it started running its program (Linux:
	// ExecSeen), nil if the record didn't see that.
	started *procinfo.Exec
	// cmdline is its command line, read as it started: kept only for the
	// few programs whose command line says what they run (see
	// SawCommandLine), "" for all others or if it couldn't be read.
	cmdline string
	// seen is when the record last knew it was running: its start, or the
	// look around when the record (re)began.
	seen  time.Time
	dests map[netip.AddrPort]*dest
	other *dest
	// names are the names it looked up, per address, with when: one
	// address can serve many names (a CDN), and the one it looked up just
	// before connecting is the one it meant.
	names       map[netip.Addr][]lookup
	first, last time.Time // its first and last activity
	rx          map[netip.AddrPort]*recvd
	rxOther     *recvd
}

// recvd is what a process received from one address.
type recvd struct {
	udp   bool
	bytes int64
	last  time.Time
}

// Record is safe for concurrent use.
type Record struct {
	mu     sync.Mutex
	procs  map[uint32][]*proc // by PID, oldest first
	nprocs int
	began  time.Time // when the record began, unbroken since; zero: not running
	why    string    // why it isn't running
	lapses []Lapse
	// forgot: what happened before this may be gone (a process forgotten
	// to stay within the limits).
	forgot time.Time
	names  map[netip.Addr]string
	old    map[netip.Addr]string // the previous generation of names
	// catchUp, set by the watcher, waits until everything that happened up
	// to a moment has reached the record (see catchup.go); nil: it can't.
	catchUp *catcher
	// creators: the record is told who made each process it hears start
	// (StartedFrom): one it wasn't told that of was running before it
	// began, its parent only the one it named (see Forebear.Unconfirmed).
	creators bool
	// late: start reports dropped as too late to be the system's (see
	// StartedFromAt).
	late int
	// kernel is the kernel's own process starts (see kernelstarts.go).
	kernel *KernelStarts
	// restore is what to take back from before the service last stopped,
	// once the record begins (see keep.go); nil: nothing.
	restore *Kept
	// files are exec files heard before their exec's report (see
	// ExecFile), oldest first.
	files []execFile
	last  func() time.Time // (see LastRead)
	now   func() time.Time
}

// New makes an empty record. It isn't running until Began says so.
func New() *Record {
	return &Record{procs: map[uint32][]*proc{}, names: map[netip.Addr]string{}, now: time.Now, why: "it hasn't started"}
}

// Began says the record is running, unbroken, from at on. round (may be
// nil) is one catch-up round: it makes sure what happened up to when it
// was called has come in, within timeout (see catchup.go, which has
// everyone asking at once share one).
func (r *Record) Began(at time.Time, round func(timeout time.Duration) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.began, r.why, r.catchUp = at, "", nil
	if r.restore != nil {
		r.restoreLocked(*r.restore)
		r.restore = nil
	}
	if round != nil {
		r.catchUp = &catcher{round: round,
			now: func() time.Time {
				r.mu.Lock()
				now := r.now
				r.mu.Unlock()
				return now()
			},
			last: func() time.Time {
				r.mu.Lock()
				last := r.last
				r.mu.Unlock()
				if last == nil {
					return time.Time{}
				}
				return last()
			}}
	}
}

// Stopped says the record isn't running from at on, and why.
func (r *Record) Stopped(at time.Time, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.began.IsZero() {
		r.lapses = append(r.lapses, Lapse{From: at, To: at, Why: why})
	}
	r.began, r.why, r.catchUp = time.Time{}, why, nil
}

// Lost says sends between from and to may have been missed.
func (r *Record) Lost(from, to time.Time, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.lapses); n > 0 && r.lapses[n-1].Why == why && !from.After(r.lapses[n-1].To.Add(time.Second)) {
		if to.After(r.lapses[n-1].To) {
			r.lapses[n-1].To = to
		}
		return
	}
	r.lapses = append(r.lapses, Lapse{From: from, To: to, Why: why})
	if len(r.lapses) > 1000 {
		r.lapses = r.lapses[len(r.lapses)-1000:]
	}
}

// Started records that a process started (or was already running when the
// record began). image is its program: the full path, or the file name
// alone where that's all there is.
func (r *Record) Started(pid, ppid uint32, start time.Time, image string) {
	r.StartedSeq(pid, ppid, start, image, 0, 0)
}

// StartedSeq is Started with the process's and its parent's sequence
// numbers (see proc.seq; 0 where not known).
func (r *Record) StartedSeq(pid, ppid uint32, start time.Time, image string, seq, parentSeq uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	path := ""
	if strings.ContainsAny(image, `\/`) {
		path = image
	}
	name := baseName(image)
	seen := r.now()
	if seen.Before(start) {
		seen = start
	}
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			if p.image == "" || p.forked && image != "" {
				p.image = name
			}
			if p.path == "" || p.forked && image != "" {
				p.path = path
			}
			p.forked = p.forked && image == ""
			if p.seq == 0 {
				p.seq, p.parentSeq = seq, parentSeq
			}
			if p.exit.IsZero() && seen.After(p.seen) {
				p.seen = seen
			}
			return // heard twice (a start event and the first look around)
		}
		if p.start.IsZero() && p.exit.IsZero() && !p.first.Before(start.Add(-sameStart)) {
			// Its sends came in before its start (the system's reports can
			// arrive out of order): the same process.
			p.ppid, p.start, p.image, p.path, p.seq, p.parentSeq, p.seen = ppid, start, name, path, seq, parentSeq, seen
			return
		}
	}
	forked := false
	if image == "" {
		// A fork runs its parent's program until it runs one of its own
		// (Execed): Linux's process connector names neither.
		if par := r.find(ppid, start, time.Time{}); par != nil {
			name, path, forked = par.image, par.path, true
		}
	}
	r.add(&proc{pid: pid, ppid: ppid, start: start, image: name, path: path, forked: forked, seq: seq, parentSeq: parentSeq, seen: seen, first: start, last: start})
}

// StartedFrom is StartedSeq with creator, the process the system says
// made it (Windows: the process its start report came from), which may
// differ from the parent it was given (see origin.go). 0: not known.
func (r *Record) StartedFrom(pid, ppid, creator uint32, start time.Time, image string, seq, parentSeq uint64) {
	r.StartedFromAt(pid, ppid, creator, start, image, seq, parentSeq, time.Time{})
}

// lateReport: a start report written this long after the process it
// names was created isn't the system's own (Windows writes it as the
// process is made, within milliseconds; three seconds leaves room for a
// loaded PC): what it says is never taken.
const lateReport = 3 * time.Second

// StartedFromAt is StartedFrom with at, the report's own time (the
// system's, as it was written; zero: not known).
//
// Reports are evidence, not the truth (Windows' event stream can't tell
// the system's reports from ones another program wrote under the same
// name). So:
//   - a report written well after the process was created (lateReport) is
//     dropped: the system writes it as the process is made;
//   - the first report for a process stands; a later one that names
//     another parent or maker never replaces it, but marks it contested
//     (unless it was written earlier than the one heard first: reports
//     can arrive out of order, and then the earlier one stands).
//
// It reports false when the report wasn't taken.
func (r *Record) StartedFromAt(pid, ppid, creator uint32, start time.Time, image string, seq, parentSeq uint64, at time.Time) bool {
	if creator == pid {
		creator = 0 // (a report from the new process itself says nothing of who made it)
	}
	if !at.IsZero() && at.Sub(start) > lateReport {
		r.mu.Lock()
		for _, p := range r.procs[pid] {
			if !p.start.IsZero() && near(p.start, start) && (p.ppid != ppid || (creator != 0 && p.creator != creator)) {
				p.contested = true
			}
		}
		r.late++
		r.mu.Unlock()
		return false
	}
	r.mu.Lock()
	for _, p := range r.procs[pid] {
		if !p.reported || p.start.IsZero() || !near(p.start, start) {
			continue
		}
		if p.ppid == ppid && (creator == 0 || p.creator == creator) {
			r.mu.Unlock()
			return true // heard twice
		}
		p.contested = true
		if !at.IsZero() && !p.reportAt.IsZero() && at.Before(p.reportAt) {
			p.ppid, p.creator, p.reportAt = ppid, creator, at
		}
		r.mu.Unlock()
		return false
	}
	r.mu.Unlock()
	r.StartedSeq(pid, ppid, start, image, seq, parentSeq)
	r.mu.Lock()
	defer r.mu.Unlock()
	if creator != 0 {
		r.creators = true
	}
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			if p.ppid != ppid {
				// Known before its report (a look around, its sends): the
				// report's parent is the system's.
				p.ppid = ppid
			}
			p.creator, p.reported, p.reportAt = creator, true, at
		}
	}
	return true
}

// ReportBeforeProcess says whether a start report written at at, for a
// process started at start, can't be about the process now running under
// that number (created at live): it was written before that process was
// created, or that process is older than the start it gives (a number
// isn't used again while its process runs). Such a report is never taken:
// the record's reports are hints, and one for a short-lived process whose
// number was used again before the report was read is lost with it (the
// kernel's own starts still have that process: see KernelStarts). A
// report for an earlier holder of the number that has ended since, with
// live between its start and at, is that holder's own.
func ReportBeforeProcess(start, at, live time.Time) bool {
	if live.IsZero() || live.Equal(start) {
		return false
	}
	return live.After(at) || live.Before(start)
}

// Contested says whether reports that disagree about who started the
// process pid (started at start) were heard: what the record says of its
// parent and maker is then unconfirmed. Late reports dropped are counted
// in Late.
func (r *Record) Contested(pid uint32, start time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			return p.contested
		}
	}
	return false
}

// Late is how many start reports were dropped for coming too late to be
// the system's own.
func (r *Record) Late() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.late
}

// TellsCreators says the record will be told who made each process it
// hears start (Windows: see StartedFrom), from now on: one it wasn't told
// that of was running before, its parent only the one it named.
func (r *Record) TellsCreators() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.creators = true
}

// Execed records that the process pid, running at at, started running the
// program image (a full path), with the command line cmdline ("" if it
// wasn't read): Linux's exec reports, read the moment they come, so a
// program that read your keys and ended within a millisecond is still
// named, with the script it ran (see Lineage, CommandLineOf). It reports
// false when the record has no process pid then.
func (r *Record) Execed(pid uint32, at time.Time, image, cmdline string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.find(pid, at, time.Time{})
	if p == nil {
		return false
	}
	if image != "" {
		p.image, p.path, p.forked = baseName(image), "", false
		if strings.ContainsAny(image, `\/`) {
			p.path = image
		}
		p.unseen, p.comm, p.execAt, p.prev = false, "", at, ""
		p.heard, p.script, p.mixed = 0, false, false
		p.cmdline, p.started = cmdline, nil
		r.dropFiles(p, at)
	}
	if len(cmdline) > maxCmdline {
		cmdline = cmdline[:maxCmdline] // (the script comes first; a command line can be megabytes)
	}
	p.cmdline = cmdline
	return true
}

// maxCmdline is the most of a command line the record keeps (see Execed):
// with maxProcs, what the record can hold stays bounded.
const maxCmdline = 4096

// CommandLineOf is the command line the record kept for the process pid
// that started at start ("" if none, or the record doesn't have it: see
// proc.cmdline, SawCommandLine): what a program that has exited was told
// to do (a script host's script, a copy tool's sources and destination),
// never read off a PID someone else may have by now.
func (r *Record) CommandLineOf(pid uint32, start time.Time) string {
	if r == nil || start.IsZero() {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			return p.cmdline
		}
	}
	return ""
}

// Ran records that the process pid that started at start now runs image
// (an exec after its fork): from then on the record knows it by that
// program, not by the one it was forked from. (Mac night 2026-12-10: an
// unsigned program forked from the shell of a .command file was on the
// record as that shell, /bin/sh, so a chain through it after it quit named
// an Apple program.) Nothing is recorded for a process the record doesn't
// have.
func (r *Record) Ran(pid uint32, start time.Time, image string) {
	if image == "" || start.IsZero() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			// (No longer its parent's program: a later look can't put the
			// parent's back, as with Execed.)
			p.image, p.forked = baseName(image), false
			if strings.ContainsAny(image, `\/`) {
				p.path = image
			}
			p.unseen, p.comm, p.prev = false, "", "" // (its exec heard after all: see ForksUnseenSince)
			return
		}
	}
}

// SawCommandLine records the command line of the process pid that started
// at start (heard with Started first), read while it ran: a COM surrogate's
// (dllhost.exe /Processid:{…}) says which Windows component it hosts, and a
// program it started may be judged by that after it has exited (see
// Lineage). Nothing is recorded for a process the record doesn't have.
func (r *Record) SawCommandLine(pid uint32, start time.Time, cmdline string) {
	if cmdline == "" {
		return
	}
	if len(cmdline) > maxCmdline {
		cmdline = cmdline[:maxCmdline] // (as Execed: a command line can be megabytes)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			p.cmdline = cmdline // (the same process, as Started takes it)
		}
	}
}

// RunningAt is the process pid that was running at at, as the record saw it
// start: when, and its program (full path where the record was told it).
// Zero and "" if the record doesn't know of one.
func (r *Record) RunningAt(pid uint32, at time.Time) (start time.Time, image string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.find(pid, at, time.Time{})
	if p == nil || p.start.IsZero() {
		return time.Time{}, ""
	}
	if p.path != "" {
		return p.start, p.path
	}
	return p.start, p.image
}

// ServiceHostOf is the service host (svchost.exe) that started the process
// pid that started at start, as far as the record can tell: its PID, when
// it started and its command line ("" if the record hasn't it yet). ok is
// false where what started it isn't a service host, or isn't known.
func (r *Record) ServiceHostOf(pid uint32, start time.Time) (host uint32, hostStart time.Time, cmdline string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if p.start.IsZero() || !near(p.start, start) {
			continue
		}
		if _, _, faked := r.realStarter(p); faked {
			return 0, time.Time{}, "", false // (it named a parent that didn't start it: see origin.go)
		}
		if par := r.parentOf(p); par != nil && strings.EqualFold(par.image, "svchost.exe") {
			return par.pid, par.start, par.cmdline, true
		}
		return 0, time.Time{}, "", false
	}
	return 0, time.Time{}, "", false
}

// StartedByDesktop reports whether the process pid that started at start
// was started by the desktop shell (explorer.exe): what the Run box and
// File Explorer's address bar start (see package pasted).
func (r *Record) StartedByDesktop(pid uint32, start time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if p.start.IsZero() || !near(p.start, start) {
			continue
		}
		if _, _, faked := r.realStarter(p); faked {
			return false // (it named Explorer, but something else started it: see origin.go)
		}
		par := r.parentOf(p)
		return par != nil && strings.EqualFold(par.image, "explorer.exe")
	}
	return false
}

// TaskScheduler reports whether a service host's command line is the Task
// Scheduler's: its own (svchost.exe -k netsvcs -p -s Schedule), or the
// group it shares with other services on a PC with little memory (-k
// netsvcs, with no -s).
func TaskScheduler(cmdline string) bool {
	c := strings.ToLower(squashSpaces(cmdline))
	if strings.Contains(c, "-s schedule") {
		return true
	}
	return strings.Contains(c, "-k netsvcs") && !strings.Contains(c, " -s ")
}

func squashSpaces(s string) string { return strings.Join(strings.Fields(s), " ") }

// Exited records that a process exited.
func (r *Record) Exited(pid uint32, start, exit time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.find(pid, exit, start); p != nil && p.exit.IsZero() {
		p.exit = exit
		if exit.After(p.last) {
			p.last = exit
		}
	}
}

// Send records that pid sent bytes to remote at at. conn: it's the start of
// a connection, not data (bytes is 0 then). Sends that stay on this PC, or go
// to no one device (multicast, broadcast), aren't kept.
func (r *Record) Send(at time.Time, pid uint32, remote netip.AddrPort, bytes int, conn, udp bool) {
	if Ignored(remote.Addr()) {
		return
	}
	var c *Contact // (told once the record is let go: see contact.go)
	defer func() { tellContact(c) }()
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.find(pid, at, time.Time{})
	if p == nil {
		p = &proc{pid: pid, first: at, last: at}
		r.add(p)
	}
	if conn && !udp && contactOn.Load() {
		name, own := r.nameOf(p, remote.Addr().Unmap())
		c = &Contact{At: at, PID: pid, Name: name, Addr: remote, Own: own}
	}
	if at.After(p.last) {
		p.last = at
	}
	if at.Before(p.first) {
		p.first = at
	}
	if p.dests == nil {
		p.dests = map[netip.AddrPort]*dest{}
	}
	d := p.dests[remote]
	if d == nil {
		if len(p.dests) >= maxDests {
			if p.other == nil {
				p.other = &dest{}
			}
			d = p.other
		} else {
			d = &dest{addr: remote, udp: udp}
			p.dests[remote] = d
		}
	}
	d.add(at, int64(bytes), conn)
}

func (r *Record) Recv(at time.Time, pid uint32, remote netip.AddrPort, bytes int, udp bool) {
	if Ignored(remote.Addr()) || bytes <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.find(pid, at, time.Time{})
	if p == nil {
		p = &proc{pid: pid, first: at, last: at}
		r.add(p)
	}
	if at.After(p.last) {
		p.last = at
	}
	if p.rx == nil {
		p.rx = map[netip.AddrPort]*recvd{}
	}
	x := p.rx[remote]
	if x == nil {
		if len(p.rx) >= maxDests {
			if p.rxOther == nil {
				p.rxOther = &recvd{}
			}
			x = p.rxOther
		} else {
			x = &recvd{udp: udp}
			p.rx[remote] = x
		}
	}
	x.bytes += int64(bytes)
	if at.After(x.last) {
		x.last = at
	}
}

func (d *dest) add(at time.Time, bytes int64, conn bool) {
	if d.first.IsZero() || at.Before(d.first) {
		d.first = at
	}
	if at.After(d.last) {
		d.last = at
	}
	if conn {
		d.conns++
	} else {
		d.sends++
		d.bytes += bytes
	}
	if n := len(d.bursts); n > 0 && !conn {
		// (A new connection starts a burst of its own: it may be to
		// another name at the same address.)
		b := &d.bursts[n-1]
		if !at.Before(b.from) && at.Sub(b.to) <= burstGap {
			if at.After(b.to) {
				b.to = at
			}
			b.bytes += bytes
			return
		}
	}
	d.bursts = append(d.bursts, burst{from: at, to: at, bytes: bytes})
	sort.Slice(d.bursts, func(i, j int) bool { return d.bursts[i].from.Before(d.bursts[j].from) })
	if len(d.bursts) > maxBursts {
		b := d.bursts[0]
		if d.older == nil {
			d.older = &burst{from: b.from, to: b.to}
		}
		if b.from.Before(d.older.from) {
			d.older.from = b.from
		}
		if b.to.After(d.older.to) {
			d.older.to = b.to
		}
		d.older.bytes += b.bytes
		d.bursts = append(d.bursts[:0], d.bursts[1:]...)
	}
}

// Resolved records the addresses a name resolved to, for pid.
func (r *Record) Resolved(at time.Time, pid uint32, name string, addrs []netip.Addr) {
	if name == "" || len(addrs) == 0 {
		return
	}
	if contactOn.Load() {
		defer tellContact(&Contact{At: at, PID: pid, Name: name, Lookup: true, Own: true})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range addrs {
		a = a.Unmap()
		if len(r.names) >= maxNames {
			r.old, r.names = r.names, map[netip.Addr]string{}
		}
		r.names[a] = name
	}
	if p := r.find(pid, at, time.Time{}); p != nil {
		if p.names == nil {
			p.names = map[netip.Addr][]lookup{}
		}
		for _, a := range addrs {
			a = a.Unmap()
			l, ok := p.names[a]
			if !ok && len(p.names) >= maxProcName {
				continue
			}
			if n := len(l); n > 0 && l[n-1].name == name {
				continue // looked up again
			}
			l = append(l, lookup{name: name, at: at})
			if len(l) > maxLookups {
				l = l[1:]
			}
			p.names[a] = l
		}
	}
}

// find is the process pid that was running at at (and started at start, if
// that's known).
func (r *Record) find(pid uint32, at, start time.Time) *proc {
	list := r.procs[pid]
	for i := len(list) - 1; i >= 0; i-- {
		p := list[i]
		if !start.IsZero() && !p.start.IsZero() {
			if near(p.start, start) {
				return p
			}
			continue
		}
		if !p.start.IsZero() && at.Before(p.start.Add(-sameStart)) {
			continue
		}
		if !p.exit.IsZero() && at.After(p.exit.Add(exitSlack)) {
			continue
		}
		return p
	}
	return nil
}

func (r *Record) add(p *proc) {
	r.procs[p.pid] = append(r.procs[p.pid], p)
	r.nprocs++
	if r.nprocs > maxProcs {
		r.trim(maxProcs * 9 / 10)
	}
}

// trim forgets exited processes, longest gone first, until at most n are
// left, and remembers that what happened before then may be gone.
func (r *Record) trim(n int) {
	var gone []*proc
	for _, list := range r.procs {
		for _, p := range list {
			if !p.exit.IsZero() || p.start.IsZero() {
				gone = append(gone, p)
			}
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].last.Before(gone[j].last) })
	for _, p := range gone {
		if r.nprocs <= n {
			break
		}
		r.forget(p)
	}
}

func (r *Record) forget(p *proc) {
	list := r.procs[p.pid]
	for i, x := range list {
		if x == p {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(r.procs, p.pid)
	} else {
		r.procs[p.pid] = list
	}
	r.nprocs--
	if p.last.After(r.forgot) {
		r.forgot = p.last
	}
}

// Prune forgets processes that exited more than keepExited ago (and those
// never heard to start or exit, quiet as long); the service calls it now
// and then.
func (r *Record) Prune() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var old []*proc
	for _, list := range r.procs {
		for _, p := range list {
			if (!p.exit.IsZero() || p.start.IsZero()) && now.Sub(p.last) > keepExited {
				old = append(old, p)
			}
		}
	}
	for _, p := range old {
		r.forget(p)
	}
	keep := r.lapses[:0]
	for _, l := range r.lapses {
		if now.Sub(l.To) < 24*time.Hour {
			keep = append(keep, l)
		}
	}
	r.lapses = keep
}

func Ignored(a netip.Addr) bool {
	a = a.Unmap()
	return !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsLinkLocalMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// LocalNetwork says whether a is on a local network (a router, a printer, a
// proxy): it left this PC, but maybe not the building.
func LocalNetwork(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast()
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func near(a, b time.Time) bool {
	d := a.Sub(b)
	return d > -sameStart && d < sameStart
}

// onStartCmd hears every process start with its command line (see
// SetOnStartCmd).
var onStartCmd atomic.Pointer[startCmd]

type startCmd struct {
	want func() bool
	fn   func(pid uint32, createTime int64, image, cmdline string)
}

// SetOnStartCmd has fn told of every process start with its create time,
// its program (a drive path) and its command line, read from the process
// at once (Windows' reports carry none: for one that has already exited,
// the one the kernel's own start carried, see kernelcmd.go), while want
// says so. The callback must not block.
func SetOnStartCmd(want func() bool, fn func(pid uint32, createTime int64, image, cmdline string)) {
	if fn == nil || want == nil {
		onStartCmd.Store(nil)
		return
	}
	onStartCmd.Store(&startCmd{want, fn})
}

// Running reports whether the record is running now (cheaper than Status).
func (r *Record) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.began.IsZero()
}

// Status is how the record is doing, for `aba doctor`.
type Status struct {
	Running bool
	Since   time.Time
	Why     string
	Procs   int
	Sending int // processes it has sends of
}

// Status summarises the record.
func (r *Record) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := Status{Running: !r.began.IsZero(), Since: r.began, Why: r.why, Procs: r.nprocs}
	for _, list := range r.procs {
		for _, p := range list {
			if len(p.dests) > 0 || p.other != nil {
				st.Sending++
			}
		}
	}
	return st
}

// recordTickers drives event loss checks and retention.
func recordTickers() (loss, prune *time.Ticker) {
	return time.NewTicker(5 * time.Second), time.NewTicker(10 * time.Minute)
}
