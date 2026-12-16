package service

// What paused, in a stall, said in plain words at the front of the stall
// line, so that nobody has to read the numbers after it to know whether ABA
// or the computer stopped; and counted (config.State.Stalls) for `aba
// doctor` and the status.

import (
	"fmt"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The verdicts' words (docs/test-runs/2026-12-10-stall.md), each with how
// long, in seconds.
var stallWords = map[string]string{
	config.StallComputer: "the whole PC (or virtual machine) was paused for about %.0f s, not only ABA",
	config.StallService:  "ABA's service was paused for about %.0f s while the PC kept running",
	config.StallUnknown:  "ABA's service didn't run for about %.0f s; can't tell whether the whole PC was paused too",
}

// stallEvidence is what a stall line knows.
type stallEvidence struct {
	mono, wall time.Duration // the stall by the steady clock and by the wall clock
	// perSec: the system's thread switches a second meanwhile (switchesKnown).
	perSec        float64
	switchesKnown bool
	// watchOn: the outside watch ran all through; watchLate how late it ran
	// itself meanwhile.
	watchOn   bool
	watchLate time.Duration
	// goStop: the Go runtime's longest stop of the whole service meanwhile
	// (at least this long: the lower bound of its histogram bucket).
	goStop time.Duration
	// busyKnown: how many CPUs the whole system kept busy over the gap
	// (busyGap: from the last heartbeat on time to right after) and over
	// the heartbeats before it (busyBefore); procinfo.SystemBusy.
	busyKnown           bool
	busyGap, busyBefore float64
}

// stallVerdict says what paused (config.Stall*), and why it says so.
func stallVerdict(e stallEvidence) (paused, why string) {
	if d := e.wall - e.mono; d > time.Second || d < -time.Second {
		return config.StallComputer, fmt.Sprintf("its clock lost track: the wall clock moved %.1f s, the steady clock %.1f s", e.wall.Seconds(), e.mono.Seconds())
	}
	if e.watchOn && e.watchLate >= 2*time.Second && e.watchLate >= e.mono/2 {
		return config.StallComputer, fmt.Sprintf("ABA's outside watch, a separate program, was held up %.1f s too", e.watchLate.Seconds())
	}
	if e.switchesKnown && e.perSec < 50 {
		return config.StallComputer, fmt.Sprintf("hardly anything ran: %.0f thread switches a second", e.perSec)
	}
	// Nothing else on it ran either. (A virtual machine held by its host,
	// 2026-12-10: the guest's clocks went on together, so they didn't tell;
	// over the readings around it the counters looked busy, from the
	// seconds before and the catch-up right after.)
	if e.busyKnown && e.busyBefore >= 0.005 && e.busyGap < e.busyBefore/10 {
		return config.StallComputer, fmt.Sprintf("nothing else on it ran either: %.3f CPUs busy over the gap, against %.2f before it", e.busyGap, e.busyBefore)
	}
	if e.goStop > 0 && e.goStop >= e.mono/2 {
		return config.StallService, fmt.Sprintf("the Go runtime itself stopped the service for at least %s", e.goStop.Round(time.Millisecond))
	}
	if e.watchOn {
		return config.StallService, "ABA's outside watch, a separate program, ran on time"
	}
	return config.StallUnknown, "the outside watch is off (aba diagnose stalls on tells next time)"
}

// verdictSay is the verdict as the front of a stall line: what paused,
// for how long (secs), and why it says so.
func verdictSay(paused, why string, secs float64) string {
	return fmt.Sprintf(stallWords[paused], secs) + " (" + why + ")"
}

// longestStop is the Go runtime's longest stop of the whole program
// counted between two readings (the lower bound of its bucket).
func (r rtReading) longestStop(before rtReading) time.Duration {
	var d time.Duration
	for _, name := range []string{"/sched/pauses/total/gc:seconds", "/sched/pauses/total/other:seconds"} {
		if lo, _, ok := r.longest(before, name); ok {
			d = max(d, time.Duration(lo*float64(time.Second)))
		}
	}
	return d
}

// switchRate is the system's thread switches a second between two readings.
func switchRate(before, after cpuReading) (float64, bool) {
	secs := after.at.Sub(before.at).Seconds()
	if after.cpu == nil || before.cpu == nil || after.switches < before.switches || after.switches == 0 || secs <= 0 {
		return 0, false
	}
	return float64(after.switches-before.switches) / secs, true
}

// stallPausedSay is what paused in a stall on record, in a few words (the
// late-wake line of a guard that woke late in its catch-up).
func stallPausedSay(paused string) string {
	switch paused {
	case config.StallComputer:
		return "the whole PC was paused"
	case config.StallService:
		return "ABA's service alone was paused"
	}
	return "can't tell what paused"
}
