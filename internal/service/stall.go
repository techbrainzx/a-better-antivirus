package service

// Stalls: times the service itself didn't get to run. PC rounds 3-5 saw a
// bait's guard take 158 s and 994 s over a step that is two short sleeps
// and two looks at the process list, nothing logged meanwhile; and three
// times the whole test VM stopped (screen, clock, guest control), once with
// most of its CPUs busy. What was running then was never known. A heartbeat
// now notices when it comes late, and says how late, whether the rest of the
// system ran meanwhile (thread switches), and which programs used the CPU:
// a stalled service, a busy program starving it, or a stopped machine (VM
// paused, host starved) each read differently.

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// stallBeat is how often the heartbeat looks; stallSay how late it must be
// to be reported.
const (
	stallBeat = 2 * time.Second
	stallSay  = 5 * time.Second
	stallBase = 10 * time.Second
)

// cpuReading is one reading of procinfo.Activity, and of the service's
// own threads.
type cpuReading struct {
	at       time.Time
	cpu      map[uint32]time.Duration
	switches uint64
	threads  []procinfo.ThreadInfo
}

func readActivity() cpuReading {
	cpu, sw, _ := procinfo.Activity()
	ts, _ := procinfo.Threads(uint32(os.Getpid()), false)
	return cpuReading{at: time.Now(), cpu: cpu, switches: sw, threads: ts}
}

// watchStalls runs the heartbeat until done. The heartbeat itself only
// reads the clock; what every program has used is read every stallBase (a
// reading on Linux opens a file per process), and a stall's report compares
// the one before it with one taken right after.
func (s *server) watchStalls(done <-chan struct{}) {
	base := readActivity()
	rt := readRuntime()
	last := base.at
	var dumped time.Time
	// How busy the whole system kept its processors, at every heartbeat
	// (one cheap reading): over a gap, against the heartbeats before it.
	busy, busyOK := procinfo.SystemBusy()
	busyAt, busyRate := last, -1.0 // busyRate: CPUs, a running average (< 0: none yet)
	for {
		select {
		case <-done:
			return
		case <-time.After(stallBeat):
		}
		now := time.Now()
		busyNow, busyNowOK := procinfo.SystemBusy()
		busyCPUs := -1.0
		if busyOK && busyNowOK && now.Sub(busyAt) > 0 {
			busyCPUs = (busyNow - busy).Seconds() / now.Sub(busyAt).Seconds()
		}
		if late := now.Sub(last) - stallBeat; late >= stallSay {
			after := readActivity()
			rtNow := readRuntime()
			names := map[uint32]string{}
			if snap, err := procinfo.Snapshot(); err == nil {
				for pid, e := range snap {
					names[pid] = e.Exe
				}
			}
			// What paused, first (stallverdict.go): the numbers follow.
			e := stallEvidence{mono: after.at.Sub(last), wall: after.at.Round(0).Sub(last.Round(0)), goStop: rtNow.longestStop(rt)}
			e.perSec, e.switchesKnown = switchRate(base, after)
			e.watchOn, e.watchLate = s.stallWatchSaw(last, after.at)
			if busyCPUs >= 0 && busyRate >= 0 {
				e.busyKnown, e.busyGap, e.busyBefore = true, busyCPUs, busyRate
			}
			paused, why := stallVerdict(e)
			report := stallReport(last, base, after, names, uint32(os.Getpid()), paused)
			s.log.Printf("stall: %s; %s", verdictSay(paused, why, e.mono.Seconds()), strings.TrimPrefix(report, "stall: "))
			s.noteStall(config.Stall{At: last, Seconds: e.mono.Seconds(), Paused: paused})
			inside := "stall: inside the service: " + rtNow.since(rt)
			if use := procinfo.ThreadUse(base.threads, after.threads, after.at.Sub(base.at), 5); use != "" {
				inside += "; its busiest threads over the readings: " + use
			}
			if dumpDue(dumped, time.Now()) {
				why := fmt.Sprintf("right after it didn't run for %.0f s", after.at.Sub(last).Seconds())
				if n, err := writeGoroutines(goroutineFile(), why); err != nil {
					inside += fmt.Sprintf("; its goroutines couldn't be written: %v", err)
				} else {
					dumped = time.Now()
					inside += fmt.Sprintf("; every goroutine's stack is in %s (%d KB)", goroutineFile(), n/1024)
				}
			} else {
				inside += "; goroutines not written again (at most once in 5 minutes)"
			}
			inside += "; what the outside watch saw meanwhile is in " + stallWatchFile()
			s.log.Printf("%s", inside)
			base, rt = after, rtNow
		} else {
			if now.Sub(base.at) >= stallBase {
				base = readActivity()
			}
			if busyCPUs >= 0 {
				if busyRate < 0 {
					busyRate = busyCPUs
				} else {
					busyRate = 0.8*busyRate + 0.2*busyCPUs
				}
			}
		}
		// The watch from outside (stallwatch.go), when on, gets every
		// heartbeat; it's started and ended here as it's switched. (Before
		// the beat's time is taken: a wait in it is the service running,
		// not a stall.)
		s.stallWatchTick()
		last = time.Now()
		busy, busyOK = procinfo.SystemBusy()
		busyAt = last
	}
}

// noteStall puts a stall on record (config.State.Stalls).
func (s *server) noteStall(st config.Stall) {
	config.UpdateState(func(state *config.State) error {
		state.AddStall(st)
		return nil
	})
}

// clockSay: when the wall clock moved more than a second more or less than
// the steady clock the stall is measured by, says so. The 2026-12-10 line
// said 16 s for 08:37:37.083 to 08:37:47.627 (10.5 s by the wall clock):
// the system's time was set or slowed meanwhile, or the machine missed its
// clock ticks (a stopped or starved VM): neither is ABA's doing.
func clockSay(from, to time.Time) string {
	return clockSayFor(to.Sub(from), to.Round(0).Sub(from.Round(0)))
}

// clockSayFor is clockSay for a stall of mono by the steady clock and wall
// by the wall clock.
func clockSayFor(mono, wall time.Duration) string {
	if d := wall - mono; d > time.Second || d < -time.Second {
		return fmt.Sprintf(" [the wall clock moved %.1f s meanwhile, the steady clock %.1f s: the time was set or slowed, or the machine missed clock ticks (a stopped VM does)]", wall.Seconds(), mono.Seconds())
	}
	return ""
}

// stallReport says what happened in a stall: the service last ran at last;
// before and after are readings taken before that and right after.
func stallReport(last time.Time, before, after cpuReading, names map[uint32]string, self uint32, paused string) string {
	// The whole PC paused (stallverdict.go): what the readings show ran was
	// before the pause and in the moment after it, never its cause.
	whole := paused == config.StallComputer
	secs := after.at.Sub(before.at).Seconds() // what the readings cover
	var b strings.Builder
	fmt.Fprintf(&b, "stall: the service didn't run for %.0f s (%s to %s)", after.at.Sub(last).Seconds(),
		last.Format("15:04:05.000"), after.at.Format("15:04:05.000"))
	b.WriteString(clockSay(last, after.at))
	if after.cpu == nil || before.cpu == nil {
		b.WriteString("; what ran meanwhile couldn't be read")
		return b.String()
	}
	// (A sum over the threads alive at each look: threads that ended
	// meanwhile take their switches with them, and the sum can even go
	// down. Round 6 printed 450480556470000640 a second then.)
	counted := after.switches >= before.switches
	perSec := 0.0
	if counted {
		perSec = float64(after.switches-before.switches) / secs
	}
	type use struct {
		pid uint32
		cpu time.Duration
	}
	var uses []use
	var total time.Duration
	for pid, t := range after.cpu {
		t0, ok := before.cpu[pid]
		if !ok {
			t0 = 0 // started meanwhile: all its time is new
		}
		if d := t - t0; d > 0 {
			uses = append(uses, use{pid, d})
			total += d
		}
	}
	sort.Slice(uses, func(i, j int) bool { return uses[i].cpu > uses[j].cpu })
	if counted {
		fmt.Fprintf(&b, "; meanwhile the system switched threads %.0f times a second and programs used %.1f CPUs", perSec, total.Seconds()/secs)
	} else {
		fmt.Fprintf(&b, "; meanwhile programs used %.1f CPUs (thread switches can't be counted: threads ended meanwhile)", total.Seconds()/secs)
	}
	switch {
	case whole:
		b.WriteString(" over the readings (taken up to 10 s before it and right after it)")
	case counted && after.switches > 0 && perSec < 50:
		// A running Windows/macOS/Linux switches thousands of times a second.
		b.WriteString(" (hardly anything ran: the whole machine was stopped or starved, e.g. a paused or overloaded VM)")
	case total.Seconds()/secs >= 0.5:
		b.WriteString(" (something was busy)")
	default:
		b.WriteString(" (the machine ran but stayed quiet: the service was blocked, not crowded out)")
	}
	if len(uses) > 0 {
		if whole {
			b.WriteString("; what ran then (before the pause and as the PC caught up, not a cause):")
		} else {
			b.WriteString("; busiest:")
		}
		for i, u := range uses {
			if i == 5 {
				break
			}
			name := names[u.pid]
			if name == "" {
				name = "?"
			}
			if u.pid == self {
				name += ", ABA's service"
			}
			fmt.Fprintf(&b, " %s (pid %d) %.2f CPUs", name, u.pid, u.cpu.Seconds()/secs)
			if i < len(uses)-1 && i < 4 {
				b.WriteString(",")
			}
		}
	}
	return b.String()
}

func dumpDue(last, now time.Time) bool {
	return last.IsZero() || now.Sub(last) >= goroutineEvery
}
