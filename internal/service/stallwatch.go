package service

// The stall watch from outside (package stallwatch): `aba stall-watch`, a
// small process of ABA's own the service starts and sends each heartbeat
// to. It notices while the service is stalled (the service's own stall
// line can only say so afterwards) and writes down what it sees from
// outside to stall-watch.txt next to service.log; and it tells the service
// when it ran late itself (the whole computer paused), for the stall line's
// verdict (stallVerdict).
//
// Off unless asked for: `aba diagnose stalls on` (the setting StallWatch),
// or ABA_STALL_WATCH=1 in the service's environment (a test). A second
// process running all the time is one more thing an update, an uninstall or
// another antivirus can trip over, so normal installs don't have it.
//
// When it's on, it never keeps ABA's files from being replaced or removed:
//   - the service ends it (closes its input, waits for it to exit, ends it
//     if it doesn't within stallWatchStop) when the watch is switched off and
//     when the service stops, which every update and uninstall does first;
//   - one still alive then doesn't block them either: Windows keeps a
//     running program's file from being overwritten or deleted, not from
//     being renamed, and install's copyInto renames the old aba.exe aside
//     (aba.exe.old-N, deleted at the next restart) before putting the new one
//     in place, as it does for an alert window left open; uninstall ends
//     every program running from ABA's folder (stopProgramsIn) before it
//     deletes it. On macOS and Linux a running program's file can be
//     replaced and removed at any time.

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/stallwatch"
)

func stallWatchFile() string { return stallwatch.File() }

const (
	// stallWatchRestarts: how often a watch that ended by itself is started
	// again, at most, in one run of the service; stallWatchAgain: how long
	// after.
	stallWatchRestarts = 5
	stallWatchAgain    = time.Minute
	// stallWatchStop: how long the service waits for the watch to end
	// after closing its input, before ending it.
	stallWatchStop = 3 * time.Second
)

// stallWatchEnv switches the watch on for a test, whatever the setting says.
const stallWatchEnv = "ABA_STALL_WATCH"

// stallWatcher is the service's side of the outside watch.
type stallWatcher struct {
	mu        sync.Mutex
	cmd       *exec.Cmd
	in        io.WriteCloser
	beats     chan struct{}
	ended     chan struct{} // closed once the running watch exited
	since     time.Time     // when the running one started
	starts    int
	lastStart time.Time
	late      []lateSeen // what it said about its own lateness, the last minute
	closed    bool       // the service is stopping: never started again
}

type lateSeen struct {
	at time.Time
	d  time.Duration
}

// stallWatchWanted: the setting, or the test's environment switch.
func (s *server) stallWatchWanted() bool {
	if os.Getenv(stallWatchEnv) == "1" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg != nil && s.cfg.StallWatch
}

// stallWatchTick runs on every heartbeat: starts or ends the watch as
// wanted, and sends a running one the heartbeat (never blocking).
func (s *server) stallWatchTick() {
	w := &s.stallWatch
	want := s.stallWatchWanted()
	w.mu.Lock()
	want = want && !w.closed
	running := w.cmd != nil
	if running {
		select {
		case <-w.ended:
			running = false
			w.cmd = nil
			s.log.Printf("stall watch: it ended by itself (started %s)", w.since.Format("15:04:05"))
		default:
		}
	}
	switch {
	case want && !running && w.starts <= stallWatchRestarts && (w.starts == 0 || time.Since(w.lastStart) >= stallWatchAgain):
		w.starts++
		w.lastStart = time.Now()
		if err := s.startStallWatchLocked(); err != nil {
			s.log.Printf("stall watch: couldn't start it: %v", err)
		}
	case !want && running:
		w.mu.Unlock()
		s.stopStallWatch("switched off")
		w.mu.Lock()
	case want && running:
		select {
		case w.beats <- struct{}{}:
		default:
		}
	}
	if !want {
		w.starts = 0 // (switched on again later: a fresh count)
	}
	w.mu.Unlock()
}

// startStallWatchLocked starts the watch (w.mu held).
func (s *server) startStallWatchLocked() error {
	w := &s.stallWatch
	c := exec.Command(s.cliExe, "stall-watch", strconv.Itoa(os.Getpid()))
	hideChild(c)
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	pid := uint32(c.Process.Pid)
	// Never frozen, whatever reaches its number (see procinfo.Protected).
	procinfo.Protect(pid)
	s.registerOwn(c.Process)
	w.cmd, w.in, w.since = c, in, time.Now()
	w.beats = make(chan struct{}, 1)
	ended := make(chan struct{})
	w.ended = ended
	beats := w.beats
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if d, ok := stallwatch.ParseLate(sc.Text()); ok {
				w.mu.Lock()
				w.late = append(w.late, lateSeen{time.Now(), d})
				if len(w.late) > 64 {
					w.late = w.late[len(w.late)-64:]
				}
				w.mu.Unlock()
			}
		}
		c.Wait()
		procinfo.Unprotect(pid)
		close(ended)
	}()
	go func() {
		for {
			select {
			case <-ended:
				return
			case <-beats:
				if _, err := io.WriteString(in, "."); err != nil {
					return
				}
			}
		}
	}()
	s.log.Printf("stall watch: on (pid %d); it writes %s when the service stalls", pid, stallWatchFile())
	return nil
}

// stopStallWatch ends a running watch: its input closed, then waited for,
// then ended if it's still there after stallWatchStop. It returns once the
// watch has exited (or couldn't be ended).
func (s *server) stopStallWatch(why string) {
	s.stopStallWatchFor(why, false)
}

// endStallWatch is stopStallWatch for good: the service is stopping.
func (s *server) endStallWatch() { s.stopStallWatchFor("the service is stopping", true) }

func (s *server) stopStallWatchFor(why string, final bool) {
	w := &s.stallWatch
	w.mu.Lock()
	if final {
		w.closed = true
	}
	c, in, ended := w.cmd, w.in, w.ended
	w.cmd = nil
	w.mu.Unlock()
	if c == nil {
		return
	}
	in.Close() // (it ends when its input closes)
	select {
	case <-ended:
	case <-time.After(stallWatchStop):
		c.Process.Kill()
		select {
		case <-ended:
		case <-time.After(stallWatchStop):
			s.log.Printf("stall watch: pid %d didn't end", c.Process.Pid)
			return
		}
	}
	s.log.Printf("stall watch: off (%s)", why)
}

// stallWatchSaw is what the watch says about a stall from start to end:
// whether it ran all along (on), and how late it ran itself meanwhile. It
// waits up to stallWatchAnswer for the watch to say (it notices its own
// lateness half a second after it runs again).
func (s *server) stallWatchSaw(start, end time.Time) (on bool, late time.Duration) {
	w := &s.stallWatch
	w.mu.Lock()
	ended := w.ended
	on = w.cmd != nil && ended != nil && w.since.Before(start)
	w.mu.Unlock()
	if !on {
		return false, 0
	}
	select {
	case <-ended:
		return false, 0
	case <-time.After(stallWatchAnswer):
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	// Only the same, uninterrupted watch can vouch for the whole interval.
	if w.cmd == nil || w.ended != ended {
		return false, 0
	}
	select {
	case <-ended:
		return false, 0
	default:
	}
	for _, l := range w.late {
		// (said after it ran again: during the stall, or just after it)
		if l.at.After(start) && l.at.Before(end.Add(stallWatchAnswer+time.Second)) {
			late = max(late, l.d)
		}
	}
	return true, late
}

// stallWatchAnswer: how long a stall line waits for the watch's word.
const stallWatchAnswer = 1500 * time.Millisecond
