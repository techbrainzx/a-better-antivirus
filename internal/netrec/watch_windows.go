package netrec

// On Windows the record comes from Windows' own event tracing, no driver:
// one private real-time session with three of Windows' providers, each
// filtered (by Windows, before anything is written) to the few events used:
//
//   - Microsoft-Windows-Kernel-Network: a TCP connection made, TCP or UDP
//     data sent (which process, to where, how many bytes).
//   - Microsoft-Windows-Kernel-Process: a process started (and by which
//     process) or exited, so what a program started is found, and a number
//     reused by another process isn't mixed up with it.
//   - Microsoft-Windows-DNS-Client: the answers to name lookups, to name
//     the addresses ("discord.com", not 162.159.135.232).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/etw"
	"github.com/vulnix0x4/a-better-antivirus/internal/pasted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// flushMillis is how often Windows hands the session's events over.
const flushMillis = 100

// SessionName is the name of ABA's trace session (logman query -ets lists it).
const SessionName = "ABA Network Record"

// sessionName is the session Watch starts (tests use their own, so they
// don't stop an installed service's).
var sessionName = SessionName

var (
	kernelNetwork = windows.GUID{Data1: 0x7DD42A49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}}
	kernelProcess = windows.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}
	dnsClient     = windows.GUID{Data1: 0x1C95126E, Data2: 0x7EEA, Data3: 0x49A9, Data4: [8]byte{0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D}}
)

// The events used.
const (
	evTCPSend4    = 10
	evTCPRecv4    = 11
	evTCPConnect4 = 12
	evTCPSend6    = 26
	evTCPRecv6    = 27
	evTCPConnect6 = 28
	evUDPSend4    = 42
	evUDPRecv4    = 43
	evUDPSend6    = 58
	evUDPRecv6    = 59
	evProcStart   = 1
	evProcStop    = 2
	evDNSDone     = 3008
)

var providers = []etw.Provider{
	networkProvider(),
	{GUID: kernelProcess, Level: 5, Keywords: 0x10, // processes
		EventIDs: []uint16{evProcStart, evProcStop}},
	{GUID: dnsClient, Level: 5, EventIDs: []uint16{evDNSDone}},
}

func networkProvider() etw.Provider {
	ids := []uint16{evTCPSend4, evTCPConnect4, evTCPSend6, evTCPConnect6, evUDPSend4, evUDPSend6}

	return etw.Provider{GUID: kernelNetwork, Level: 5, Keywords: 0x30, // IPv4, IPv6
		EventIDs: ids}
}

// watcher is the running session and what it has seen.
type watcher struct {
	s    *etw.Session
	r    *Record
	self uint32
	// last is the time of the latest event read (unix nanoseconds).
	last atomic.Int64
	// mark is the port of the loopback send that shows the session has
	// caught up (see catchUp); seen is set when it's read.
	markPort atomic.Uint32
	seen     atomic.Bool
	logf     func(string, ...any)
	// said is when each writer of a report that came before its process
	// was last named in the log (a few, so a flood can't fill the log).
	saidMu sync.Mutex
	said   map[uint32]time.Time
}

// premature names, in the log, the writer of a start report that came
// before the process it names (at most once a minute per writer).
func (w *watcher) premature(pid, writer uint32, at time.Time) {
	w.saidMu.Lock()
	if w.said == nil || len(w.said) > 64 {
		w.said = map[uint32]time.Time{}
	}
	last, ok := w.said[writer]
	if ok && at.Sub(last) < time.Minute {
		w.saidMu.Unlock()
		return
	}
	w.said[writer] = at
	w.saidMu.Unlock()
	if w.logf == nil {
		return
	}
	// (Usually a short-lived process whose number was used again before the
	// report was read: nobody's doing. The report's writer is named only
	// where the system's own process events say it didn't start the
	// process now under that number.)
	if live, err := procinfo.LiveCreateTime(pid); err == nil {
		if maker, ok := w.r.Kernel().MakerOf(pid, etw.FileTime(live)); ok && maker != writer {
			name := "unknown"
			if p, err := procinfo.ImagePath(writer); err == nil && p != "" {
				name = p
			}
			w.logf("process record: a start report for pid %d doesn't match the process now under that number, and came from pid %d (%s), which the system says didn't start it: not taken", pid, writer, name)
			return
		}
	}
	w.logf("process record: a start report for pid %d doesn't match the process now under that number: not taken", pid)
}

// Watch keeps r from Windows' event tracing until ctx is done, or the
// session fails. r says, all along, whether it's running.
func Watch(ctx context.Context, r *Record, logf func(string, ...any)) error {

	etw.FlushMillis = flushMillis
	s, err := etw.Start(sessionName, providers)

	if err != nil {
		r.Stopped(time.Now(), "it couldn't start: "+err.Error())
		return err
	}
	w := &watcher{s: s, r: r, self: uint32(os.Getpid()), logf: logf}

	s.OnEvent = w.event
	s.OnLost = func(at time.Time, why string) { r.Lost(at.Add(-2*time.Second), at, why) }
	// The kernel's own process starts, in a session of their own that only
	// the kernel writes to: what says who made each process (the start
	// reports above only say where to look).
	kctx, kstop := context.WithCancel(ctx)
	kdone := make(chan struct{})
	go func() { defer close(kdone); watchKernel(kctx, r.Kernel(), logf) }()
	defer func() { kstop(); <-kdone }()
	began := time.Now()
	// Each start it hears says who made it: one running already was not
	// seen starting (see Forebear.Unconfirmed), from the first look on.
	r.TellsCreators()
	// The processes already running, so their children and their sends are
	// placed (the session is on already: one starting now is heard either
	// way, and Started takes it once).
	// Each with its program's full path where Windows says it, so a
	// launcher that exits later can still be judged by its file (see
	// Lineage).
	if snap, err := procinfo.Snapshot(); err == nil {
		for _, e := range snap {
			if e.CreateTime != 0 {
				img := e.Exe
				if p, err := procinfo.ImagePath(e.PID); err == nil && p != "" {
					if ct, err := procinfo.CreateTime(e.PID); err == nil && ct == e.CreateTime {
						img = p // (still the process the snapshot saw)
					}
				}
				r.Started(e.PID, e.PPID, etw.FileTime(e.CreateTime), img)
				keepCommandLine(r, e.PID, etw.FileTime(e.CreateTime), img)
			}
		}
	}
	done := make(chan error, 1)
	go func() { done <- s.Read() }()
	r.LastRead(func() time.Time {
		if n := w.last.Load(); n != 0 {
			return time.Unix(0, n)
		}
		return time.Time{}
	})
	r.Began(began, w.catchUp)
	logf("network record: on (Windows event tracing)")

	tick, prune := recordTickers()
	defer tick.Stop()
	defer prune.Stop()

	var lostEv, lostBuf uint32
	lastPoll := began
	for {
		select {
		case <-ctx.Done():
			s.Stop()
			<-done
			r.Stopped(time.Now(), "the service stopped")
			return nil
		case err := <-done:
			if err == nil {
				err = fmt.Errorf("Windows stopped it")
			}
			r.Stopped(time.Now(), err.Error())
			etw.StopByName(sessionName)
			return err
		case now := <-tick.C:
			ev, buf, err := s.Losses()
			if err == nil && (ev > lostEv || buf > lostBuf) {
				r.Lost(lastPoll.Add(-2*time.Second), now, fmt.Sprintf("Windows dropped %d of its reports (it was too busy)", (ev-lostEv)+(buf-lostBuf)))
				logf("network record: Windows dropped %d events, %d buffers", ev-lostEv, buf-lostBuf)
				lostEv, lostBuf = ev, buf
			}
			lastPoll = now
		case <-prune.C:
			r.Prune()

		}
	}
}

// catchUp makes sure what happened up to now has been read: it sends a
// datagram to itself (on loopback, so nothing leaves, and the record doesn't
// keep it), has Windows hand over what it has, and waits to read that send.
// It's one catch-up round: the record runs one at a time, shared by all
// who ask meanwhile (see catchup.go), so the mark is never another's.
func (w *watcher) catchUp(timeout time.Duration) bool {
	mark := time.Now()
	w.seen.Store(false)
	if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err == nil {
		port := c.LocalAddr().(*net.UDPAddr).Port
		w.markPort.Store(uint32(port))
		c.WriteToUDP([]byte("aba"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		defer c.Close()
	}
	defer w.markPort.Store(0)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		w.s.Flush()
		if k := kernelLive.Load(); k != nil {
			k.Flush()
		}
		// Its own send read, or (should Windows not report sends to itself)
		// anything that happened after it asked.
		if w.seen.Load() || (time.Since(mark) > time.Second && w.last.Load() >= mark.UnixNano()) {
			// Events come in buffers, one per processor: one more round
			// for the others.
			time.Sleep(100 * time.Millisecond)
			w.s.Flush()
			time.Sleep(100 * time.Millisecond)
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// events counts the events read (for the cost test).
var events atomic.Int64

func (w *watcher) event(e *etw.EventRecord) {
	events.Add(1)
	at := e.Time()
	if n := at.UnixNano(); n > w.last.Load() {
		w.last.Store(n)
	}
	d := e.Data()
	switch e.Header.ProviderID {
	case kernelNetwork:
		w.network(at, e.Header.ID, d)
	case kernelProcess:
		switch e.Header.ID {
		case evProcStart:
			if s, ok := procStart(at, e.Header.Version, d); ok {
				if ct, err := procinfo.LiveCreateTime(s.pid); err == nil && ReportBeforeProcess(s.start, at, etw.FileTime(ct)) {
					w.premature(s.pid, e.Header.ProcessID, at)
					return
				}
				// (A report the record doesn't take, written too late to be
				// the system's own or naming another maker than the first,
				// starts nothing here: see StartedFromAt.)
				if !w.r.StartedFromAt(s.pid, s.ppid, e.Header.ProcessID, s.start, w.drivePath(s.image), s.seq, s.parentSeq, at) {
					return
				}
				keepCommandLine(w.r, s.pid, s.start, s.image)

				if f := onStartCmd.Load(); f != nil && f.want() {
					w.startCmd(f, s.pid, s.start, w.drivePath(s.image))
				}
			}
		case evProcStop:
			if pid, start, exit, ok := procStop(at, d); ok {
				w.r.Exited(pid, start, exit)
			}
		}
	case dnsClient:
		if e.Header.ID != evDNSDone {
			return
		}
		name, off := utf16z(d, 0)
		if off < 0 || off+16 > len(d) {
			return
		}
		status := le32(d, off+12)
		results, _ := utf16z(d, off+16)
		if name != "" {
			tellName(at, e.Header.ProcessID, strings.TrimSuffix(strings.ToLower(name), ".")) // (answered or not: see names.go)
		}
		if status != 0 || name == "" {
			return
		}
		if addrs := DNSAddrs(results); len(addrs) > 0 {
			name = strings.TrimSuffix(strings.ToLower(name), ".")
			w.r.Resolved(at, e.Header.ProcessID, name, addrs)
		}

	}
}

func (w *watcher) network(at time.Time, id uint16, d []byte) {
	var v6, conn, udp bool
	switch id {

	case evTCPSend4:
	case evTCPConnect4:
		conn = true
	case evUDPSend4:
		udp = true
	case evTCPSend6:
		v6 = true
	case evTCPConnect6:
		v6, conn = true, true
	case evUDPSend6:
		v6, udp = true, true
	default:
		return
	}
	n := 20
	if v6 {
		n = 44
	}
	if len(d) < n {
		return
	}
	pid, size := le32(d, 0), le32(d, 4)
	var addr netip.Addr
	var port uint16
	if v6 {
		addr = netip.AddrFrom16([16]byte(d[8:24]))
		port = binary.BigEndian.Uint16(d[40:42])
	} else {
		addr = netip.AddrFrom4([4]byte(d[8:12]))
		port = binary.BigEndian.Uint16(d[16:18])
	}
	if pid == w.self && udp && addr.Unmap().IsLoopback() {
		if mp := w.markPort.Load(); mp != 0 && uint32(port) == mp {
			w.seen.Store(true)
		}
		return
	}

	if conn {
		size = 0
	}

	w.r.Send(at, pid, netip.AddrPortFrom(addr.Unmap(), port), int(size), conn, udp)
}

// procStart reads a process start event. Since Windows 10 it carries the
// process's sequence number after its ID (and its parent's after the
// parent's ID), and its elevation and integrity level before its image name;
// older versions don't. The start time tells the layouts apart: it has to be
// a moment before the event. The image is the kernel's name for the file
// (\Device\HarddiskVolume3\Users\…).
func procStart(at time.Time, version uint8, d []byte) (s started, ok bool) {
	if len(d) >= 52 && plausible(at, d, 12) {
		// ProcessID, ProcessSequenceNumber, CreateTime, ParentProcessID,
		// ParentProcessSequenceNumber, SessionID, Flags, elevation type,
		// elevated, MandatoryLabel (a SID), ImageName…
		img := -1
		if n := int(d[49]); 48+8+4*n <= len(d) {
			img = 48 + 8 + 4*n
		}
		if img > 0 {
			s.image, _ = utf16z(d, img)
		}
		s.pid, s.seq, s.start, s.ppid, s.parentSeq = le32(d, 0), le64(d, 4), etw.FileTime(int64(le64(d, 12))), le32(d, 20), le64(d, 24)
		return s, true
	}
	if len(d) >= 20 && plausible(at, d, 4) {
		// ProcessID, CreateTime, ParentProcessID, SessionID, [Flags,] ImageName
		img := 20
		if version >= 1 {
			img = 24
		}
		s.image, _ = utf16z(d, img)
		s.pid, s.start, s.ppid = le32(d, 0), etw.FileTime(int64(le64(d, 4))), le32(d, 12)
		return s, true
	}
	return started{}, false
}

// started is what a process start event says.
type started struct {
	pid, ppid      uint32
	seq, parentSeq uint64
	start          time.Time
	image          string
}

// commandLineOf are the programs whose command line the record keeps (by
// file name): Windows' COM surrogate, whose /Processid:{…} says which
// Windows component it hosts. One hosting a component that runs programs
// as administrator without asking is how malware skips the prompt (issue
// #101: BigoApp's Java restarts itself through CMSTPLUA), and the surrogate
// is often gone by the time what it started reads a bait. Windows' process
// start reports carry no command line, so it's read from the process
// itself, at once: a handful of programs, a cheap read each.
//
// Also a command interpreter or script host the desktop shell starts (the
// Run box, File Explorer's address bar: see package pasted).
//
// Also what the Task Scheduler's service host starts (its tasks; not what
// other services start, which is far more): a task's command line is what
// ties a program to the task that started it (see classify's byTask), and
// what Windows' SilentCleanup task ran with %windir% changed under it is a
// way around the administrator prompt; the program it started is often
// gone when what that started reads a bait.
//
// Also Windows' own tools that stop a service, end a process or clear a
// log when told to (sc, net, taskkill, wevtutil): which of them stopped
// Windows' Event Log, and so what started it, is read from their command
// lines after the log has gone (the service's eventlog_windows.go). They
// exit at once, before anything else could ask.
var commandLineOf = map[string]bool{"dllhost.exe": true,
	"sc.exe": true, "net.exe": true, "net1.exe": true, "taskkill.exe": true, "wevtutil.exe": true}

// keepCommandLine reads and keeps the command line of the process pid that
// started at start, if it's one of commandLineOf or a task's, while it's
// still that process (its creation time is checked after the read: never
// someone else's that got its PID). One that has exited already is left
// without.
func keepCommandLine(r *Record, pid uint32, start time.Time, image string) {
	// (A command interpreter the Run box or the address bar started: what
	// it was told to run is how a paste scam is told afterwards, and it's
	// often gone by then: see package pasted.)
	if !commandLineOf[strings.ToLower(baseName(image))] && !(pasted.Launcher(image) && r.StartedByDesktop(pid, start)) {
		host, hostStart, hostCL, ok := r.ServiceHostOf(pid, start)
		if !ok {
			return
		}
		if hostCL == "" {
			// (Read once per service host, the first time it starts
			// something, and kept.)
			if hostCL = liveCommandLine(host, hostStart); hostCL == "" {
				return
			}
			r.SawCommandLine(host, hostStart, hostCL)
		}
		if !TaskScheduler(hostCL) {
			return
		}
	}
	if cl := liveCommandLine(pid, start); cl != "" {
		r.SawCommandLine(pid, start, cl)
	}
}

// liveCommandLine is the command line of the process pid that started at
// start, if it's still that process ("" otherwise).
func liveCommandLine(pid uint32, start time.Time) string {
	cl, err := procinfo.CommandLine(pid)
	if err != nil || cl == "" {
		return ""
	}
	if ct, err := procinfo.CreateTime(pid); err != nil || !etw.FileTime(ct).Equal(start) {
		return ""
	}
	return cl
}

// drivePath turns the kernel's name for a program's file into the one
// everything else uses (C:\Users\…), so the record can name and check it
// once it has exited. A name it can't turn is kept as the file name alone:
// it's never mistaken for a path it isn't.
func (w *watcher) drivePath(nt string) string {
	if p := procinfo.DrivePath(nt); p != "" {
		return p
	}
	return baseName(nt)
}

// procStop reads a process stop event (the same two layouts).
func procStop(at time.Time, d []byte) (pid uint32, start, exit time.Time, ok bool) {
	switch {
	case len(d) >= 28 && plausible(at, d, 12):
		return le32(d, 0), etw.FileTime(int64(le64(d, 12))), etw.FileTime(int64(le64(d, 20))), true
	case len(d) >= 20 && plausible(at, d, 4):
		return le32(d, 0), etw.FileTime(int64(le64(d, 4))), etw.FileTime(int64(le64(d, 12))), true
	}
	return 0, time.Time{}, time.Time{}, false
}

// plausible: the FILETIME at d[i:] is a moment in the 30 years before at.
func plausible(at time.Time, d []byte, i int) bool {
	t := etw.FileTime(int64(le64(d, i)))
	return !t.IsZero() && !t.After(at.Add(5*time.Second)) && t.After(at.AddDate(-30, 0, 0))
}

func le32(b []byte, i int) uint32 { return binary.LittleEndian.Uint32(b[i:]) }
func le64(b []byte, i int) uint64 { return binary.LittleEndian.Uint64(b[i:]) }

// utf16z reads a zero-terminated UTF-16 string at b[i:], and says where what
// follows it starts (-1 if it isn't terminated).
func utf16z(b []byte, i int) (string, int) {
	var u []uint16
	for j := i; j+1 < len(b); j += 2 {
		c := binary.LittleEndian.Uint16(b[j:])
		if c == 0 {
			return string(utf16.Decode(u)), j + 2
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u)), -1
}

// kernelSessionName is the session of the kernel's own process events.
var kernelSessionName = "ABA Process Starts"

// kernelProcessEvents is the kernel's classic "Process" event group.
var kernelProcessEvents = windows.GUID{Data1: 0x3d6fa8d0, Data2: 0xfe05, Data3: 0x11d0, Data4: [8]byte{0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}}

// kernelLive is the running kernel session (nil: none).
var kernelLive atomic.Pointer[etw.Session]

// watchKernel keeps k from the kernel's own process events until ctx is
// done. The session is in system-logger mode: only the kernel writes to
// it, and only an administrator (the service) can start one. Where it
// can't start, or stops, it's tried again (after 5 s, then longer, up to 5
// minutes); meanwhile k says why it's off, and nothing a caught program
// started earlier is frozen on the record's word (see
// engine.KernelStarts).
func watchKernel(ctx context.Context, k *KernelStarts, logf func(string, ...any)) {
	wait, said := 5*time.Second, ""
	var stops stopTeller
	for ctx.Err() == nil {
		began := time.Now()
		why := runKernel(ctx, k, logf, func() { stops.began(k) })
		if ctx.Err() != nil {
			return
		}
		quick := stops.ended(k, why, time.Now())
		k.Stopped(why)
		if why != said {
			logf("process record: the system's own process events aren't read (%s): what a caught program started earlier and left running is named on the catch, not frozen; trying again", why)
			said = why
		}
		if time.Since(began) > 10*time.Minute || quick {
			wait = 5 * time.Second // (it ran a good while, or was stopped: a fresh start)
		}
		next := wait
		if quick {
			next = time.Second // (stopped while it ran: again at once, however often)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
		if !quick {
			if wait *= 2; wait > 5*time.Minute {
				wait = 5 * time.Minute
			}
		}
	}
}

// kernelWhy says, in plain words, why the session couldn't start.
func kernelWhy(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_NO_SYSTEM_RESOURCES):
		return "Windows' limit of such recordings is reached (other tools, such as performance or security tools, use them all)"
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return "Windows refused it"
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return "another recording has its name"
	}
	return "it couldn't start"
}

// lastKernelErr is the last error the session's start or end gave, said in
// the log once (the reason Home shows is one of a few fixed ones).
var lastKernelErr atomic.Value

func logKernelErr(logf func(string, ...any), what string, err error) {
	if e := what + ": " + err.Error(); lastKernelErr.Swap(e) != e {
		logf("process record: %s", e)
	}
}

// firstFlags: the first kernel event's header flags were logged.
var firstFlags atomic.Bool

// runKernel reads the session until ctx is done or it stops; it says why
// it stopped.
func runKernel(ctx context.Context, k *KernelStarts, logf func(string, ...any), began func()) string {
	// (256 buffers: a burst of starts with long command lines shouldn't
	// make Windows drop any.)
	s, err := etw.StartWith(kernelSessionName, nil, etw.Options{KernelFlags: etw.FlagProcess, FlushMillis: flushMillis, BufferKB: 64, MinBuffers: 16, MaxBuffers: 256})
	if err != nil {
		logKernelErr(logf, "the system's process events couldn't start", err)
		return kernelWhy(err)
	}
	kernelLive.Store(s)
	defer kernelLive.CompareAndSwap(s, nil)
	s.OnEvent = func(e *etw.EventRecord) {
		if e.Header.ProviderID == kernelProcessEvents {
			if firstFlags.CompareAndSwap(false, true) {
				logf("process record: the system's process events come with header flags %#04x", e.Header.Flags)
			}
			k.KernelEventV(e.Header.Version, e.Header.Opcode, e.Header.Flags, e.Header.ProcessID, e.Time(), e.Data())
		}
	}
	s.OnLost = func(at time.Time, why string) { k.Lost(at.Add(-2*time.Second), at) }
	k.Began(time.Now())
	began()
	done := make(chan error, 1)
	go func() { done <- s.Read() }()
	logf("process record: the system's own process events are on")
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	prune := time.NewTicker(10 * time.Minute)
	defer prune.Stop()
	var lostEv, lostBuf uint32
	lastPoll, saidNoMaker := time.Now(), false
	var flags flagCheck // (this run's answers)
	saidUnchecked := false
	for {
		select {
		case <-ctx.Done():
			s.Stop()
			<-done
			return "the service stopped"
		case err := <-done:
			etw.StopByName(kernelSessionName)
			if err == nil {
				return stoppedBySomething
			}
			logKernelErr(logf, "the system's process events stopped", err)
			return stoppedItself
		case now := <-tick.C:
			if ev, buf, err := s.Losses(); err == nil && (ev > lostEv || buf > lostBuf) {
				k.Lost(lastPoll.Add(-2*time.Second), now)
				logf("process record: Windows dropped %d of its own process events, %d buffers", ev-lostEv, buf-lostBuf)
				lostEv, lostBuf = ev, buf
			}
			lastPoll = now
			stop, unknown := flags.next(s.KernelFlags())
			k.SetUnchecked(unknown)
			if unknown && !saidUnchecked {
				saidUnchecked = true
				logf("process record: Windows doesn't say which of its events ABA's recording gets: whether it still gets program starts can't be checked on this Windows (no alert for that)")
			}
			if stop {
				logf("process record: the system's process events were switched off in ABA's recording: starting it again")
				s.Stop()
				<-done
				etw.StopByName(kernelSessionName)
				return stoppedBySomething
			}
			if !saidNoMaker && k.NoMaker() > 0 {
				saidNoMaker = true
				logf("process record: the system's own process events don't say who made each process here: what a caught program started earlier and left running is named on the catch, not frozen")
			}
		case now := <-prune.C:
			k.Prune(now)
		}
	}
}

// startCmd tells f of the start of pid at start, running image: with its
// command line read from it while it runs, else (a quick program that has
// already ended) the one the kernel's own start carried, at its start time
// (looked for again a moment later if that hasn't come in yet).
func (w *watcher) startCmd(f *startCmd, pid uint32, start time.Time, image string) {
	if cl := liveCommandLine(pid, start); cl != "" {
		if ct, _ := procinfo.CreateTime(pid); ct != 0 {
			f.fn(pid, ct, image, cl)
			return
		}
	}
	k := w.r.kernel
	if k == nil || start.IsZero() {
		return
	}
	ft := windows.NsecToFiletime(start.UnixNano())
	ct := int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
	if cl := k.CommandLineAt(pid, start); cl != "" {
		f.fn(pid, ct, image, cl)
		return
	}
	var try func(i int)
	try = func(i int) {
		if i >= len(kernelCmdRetries) {
			return
		}
		time.AfterFunc(kernelCmdRetries[i]-prevRetry(i), func() {
			if cl := k.CommandLineAt(pid, start); cl != "" {
				f.fn(pid, ct, image, cl)
				return
			}
			try(i + 1)
		})
	}
	try(0)
}
