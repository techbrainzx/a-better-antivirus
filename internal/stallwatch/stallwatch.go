// Package stallwatch watches ABA's service from outside it: `aba
// stall-watch`, a small process of its own the service starts and sends a
// heartbeat to.
//
// The service's own stall line (package service, stall.go) is written by
// the service, after the stall: whatever stopped it (a stop of the whole
// Go runtime that couldn't finish, a thread of it suspended, a stopped
// machine) is over by then. This watch runs on its own runtime, so it
// notices while the service is stalled, and writes down what can be seen
// from outside, once a second: each of the service's threads (running or
// waiting, on what, its suspend count, how much processor time it used,
// and on x64 Windows where a busy one is running), whether the whole
// process is suspended, how busy the machine is, and whether this watch
// itself ran on time (if it didn't either, the whole machine stopped).
// docs/test-runs/2026-12-10-stall.md says how to read it.
//
// It costs nothing while the service runs: a byte through a pipe every
// heartbeat, and this process waiting for it.
package stallwatch

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	// Beat is how often the service sends a heartbeat (its stall watch's).
	Beat = 2 * time.Second
	// Late is how late a heartbeat must be for this watch to start looking.
	Late = 3 * time.Second
	// every: how often it looks while the service is stalled, at most
	// maxSamples times; tick: how often it checks the heartbeat.
	every      = time.Second
	maxSamples = 60
	tick       = 500 * time.Millisecond
	// FileCap is the most one file holds (the rest is cut).
	FileCap = 1 << 20
)

// File is where the last stall's record goes (the one before it: Old).
func File() string { return filepath.Join(paths.DataDir(), "stall-watch.txt") }

// Old is where the record of the stall before the last one is kept.
func Old() string { return filepath.Join(paths.DataDir(), "stall-watch.old.txt") }

// Run watches pid's heartbeats on in until in closes. Each stall it sees
// goes to file (the one before to old). Whenever this watch itself runs a
// second or more late (the whole computer paused), it says so on out, as a
// line "late MS" (the service's stall line tells by it what paused).
func Run(in io.Reader, out io.Writer, pid uint32, file, old string) error {
	w := &watch{pid: pid, file: file, old: old, start: time.Now(), out: out}
	return w.run(in)
}

// LateLine is what Run writes on out when it ran late by d.
func LateLine(d time.Duration) string { return fmt.Sprintf("late %d\n", d.Milliseconds()) }

// ParseLate reads a LateLine.
func ParseLate(line string) (time.Duration, bool) {
	var ms int64
	if _, err := fmt.Sscanf(line, "late %d", &ms); err != nil {
		return 0, false
	}
	return time.Duration(ms) * time.Millisecond, true
}

// SelfLate: how late this watch must run to say so.
const SelfLate = time.Second

type watch struct {
	pid       uint32
	file, old string
	start     time.Time
	out       io.Writer
	beats     atomic.Int64 // how many heartbeats came
	lastBeat  atomic.Int64 // when the last one came (since start, monotonic)
	lastWall  atomic.Int64 // and by the wall clock (UnixNano)
}

func (w *watch) since() time.Duration { return time.Since(w.start) }

func (w *watch) run(in io.Reader) error {
	w.beat()
	closed := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				w.beat()
			}
			if err != nil {
				closed <- err
				return
			}
		}
	}()
	t := time.NewTicker(tick)
	defer t.Stop()
	var ep *episode
	prev := time.Now()
	var selfLate []lateAt // this watch's own delays, the last 20 s
	for {
		select {
		case err := <-closed:
			if !errors.Is(err, io.EOF) {
				if ep != nil {
					ep.end("heartbeat read failed: " + err.Error())
				}
				return fmt.Errorf("reading service heartbeat: %w", err)
			}
			if ep != nil {
				ep.end("the service closed the watch (it stopped or restarted)")
			}
			return nil
		case <-t.C:
		}
		now := time.Now()
		late := now.Sub(prev) - tick
		prev = now
		if late >= SelfLate && w.out != nil {
			io.WriteString(w.out, LateLine(late))
		}
		selfLate = append(selfLate, lateAt{now, late})
		for len(selfLate) > 0 && now.Sub(selfLate[0].at) > 20*time.Second {
			selfLate = selfLate[1:]
		}
		gap := w.since() - time.Duration(w.lastBeat.Load())
		if ep == nil {
			if gap >= Beat+Late {
				// (Its first look half a tick on: what each thread used is
				// counted from the look begin takes.)
				ep = w.begin(gap, maxLate(selfLate))
			}
			continue
		}
		if w.beats.Load() != ep.beats {
			ep.end(fmt.Sprintf("the service's heartbeat came back %.1f s after the last one (by the wall clock %.1f s)",
				(time.Duration(w.lastBeat.Load()) - ep.lastBeat).Seconds(), time.Unix(0, w.lastWall.Load()).Sub(ep.lastWall).Seconds()))
			ep = nil
			continue
		}
		if ep.samples < maxSamples && now.Sub(ep.lastSample) >= every-tick/2 {
			ep.sample(late)
		}
	}
}

func (w *watch) beat() {
	w.lastBeat.Store(int64(w.since()))
	w.lastWall.Store(time.Now().UnixNano())
	w.beats.Add(1)
}

type lateAt struct {
	at   time.Time
	late time.Duration
}

func maxLate(l []lateAt) time.Duration {
	var m time.Duration
	for _, x := range l {
		m = max(m, x.late)
	}
	return m
}

// episode is one stall being written down.
type episode struct {
	w          *watch
	f          *capped
	beats      int64
	lastBeat   time.Duration // monotonic, since w.start
	lastWall   time.Time
	began      time.Time
	samples    int
	lastSample time.Time
	look       *looker
	worstSelf  time.Duration
}

func (w *watch) begin(gap, selfLate time.Duration) *episode {
	os.Remove(w.old)
	os.Rename(w.file, w.old)
	f, err := os.OpenFile(w.file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	ep := &episode{w: w, f: &capped{max: FileCap}, beats: w.beats.Load(), lastBeat: time.Duration(w.lastBeat.Load()),
		lastWall: time.Unix(0, w.lastWall.Load()), began: time.Now(), look: newLooker(w.pid)}
	ep.lastSample = ep.began.Add(-every / 2)
	if err == nil {
		ep.f.w = f
	}
	wall := time.Now().Round(0).Sub(ep.lastWall)
	ep.printf("stall watch: ABA's service (pid %d) sent no heartbeat for %.1f s (the last at %s; by the wall clock %.1f s ago).\n",
		w.pid, gap.Seconds(), ep.lastWall.Format("2006-01-02 15:04:05.000"), wall.Seconds())
	ep.printf("This watch itself ran on time until now: its longest delay in the last 20 s was %d ms (seconds here mean the whole machine stopped).\n", selfLate.Milliseconds())
	ep.printf("Service's program files in memory: %s\n\n", ep.look.modules())
	return ep
}

func (ep *episode) printf(format string, a ...any) { fmt.Fprintf(ep.f, format, a...) }

func (ep *episode) sample(selfLate time.Duration) {
	now := time.Now()
	ep.samples++
	ep.lastSample = now
	ep.worstSelf = max(ep.worstSelf, selfLate)
	ep.printf("--- %s (%.1f s without a heartbeat; this watch %d ms late)\n", now.Format("15:04:05.000"),
		(ep.w.since() - ep.lastBeat).Seconds(), selfLate.Milliseconds())
	ep.printf("%s\n", ep.look.look(ep.samples == 1 || ep.samples%10 == 0))
}

func (ep *episode) end(why string) {
	ep.printf("=== %s; %d looks; this watch's own longest delay meanwhile %d ms.\n", why, ep.samples, ep.worstSelf.Milliseconds())
	if ep.f.w != nil {
		ep.f.w.Close()
	}
}

// capped writes to w until max bytes, then says it cut the rest.
type capped struct {
	w    *os.File
	n    int
	max  int
	full bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.w == nil || c.full {
		return len(p), nil
	}
	if c.n+len(p) > c.max {
		c.full = true
		c.w.WriteString("\n[cut: this file holds at most 1 MB]\n")
		return len(p), nil
	}
	n, err := c.w.Write(p)
	c.n += n
	return len(p), err
}

// looker looks at the service's threads, keeping the last look to tell
// what each used since.
type looker struct {
	pid  uint32
	mods []procinfo.Module
	// created: when the service started, as the look began. A thread is
	// only ever paused (ThreadPC) while its number is still that
	// service's, never a program's that got the number after it.
	created int64
	prev    []procinfo.ThreadInfo
	at      time.Time
	sys     *sysReading
}

func newLooker(pid uint32) *looker {
	l := &looker{pid: pid, mods: procinfo.ModuleMap(pid)}
	l.created, _ = procinfo.CreateTime(pid)
	l.prev, _ = procinfo.Threads(pid, false)
	l.at = time.Now()
	l.sys = readSys()
	return l
}

func (l *looker) modules() string {
	if len(l.mods) == 0 {
		return "(not read on this system)"
	}
	s := ""
	for i, m := range l.mods {
		if i == 12 {
			s += fmt.Sprintf(" and %d more", len(l.mods)-12)
			break
		}
		if i > 0 {
			s += ", "
		}
		s += fmt.Sprintf("%s at 0x%x", m.Name, m.Base)
	}
	return s
}
