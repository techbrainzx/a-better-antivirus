package config

// Stalls: the times ABA's service didn't get to run (package service,
// stall.go), with what paused, kept for a week, so that a tester can say "no
// stalls" or "2, both whole-computer pauses" without reading the log
// (`aba doctor`, the status).

import (
	"fmt"
	"strings"
	"time"
)

// What paused, in a stall.
const (
	StallComputer = "computer" // the whole computer paused (not ABA)
	StallService  = "service"  // ABA's service paused while the computer kept running
	StallUnknown  = "unknown"  // can't tell
)

// stallKeep, stallMax: how long a stall is kept on record, and how many at most.
const (
	stallKeep = 7 * 24 * time.Hour
	stallMax  = 200
)

// Stall is one stall on record.
type Stall struct {
	At      time.Time `json:"at"`
	Seconds float64   `json:"seconds"`
	Paused  string    `json:"paused"` // StallComputer, StallService, StallUnknown
	// CatchUps: bait guards that woke late in this stall's catch-up (see
	// AddCatchUp), counted with it, not as late wakes of their own.
	CatchUps int `json:"catchUps,omitempty"`
}

// StallLateWake: a bait guard that woke late (State.LateWakes; Seconds is
// how late).
const StallLateWake = "late wake"

// AddStall puts a stall on record, dropping those older than a week (and the
// oldest past stallMax).
func (st *State) AddStall(s Stall) { st.Stalls = addKept(st.Stalls, s) }

// AddLateWake puts a guard that woke late on record, the same way.
func (st *State) AddLateWake(s Stall) {
	s.Paused = StallLateWake
	st.LateWakes = addKept(st.LateWakes, s)
}

// catchUpSlack: a guard woke late in a stall's catch-up when its open came
// before the stall had ended, or at most this long after (the heartbeat that
// measures a stall looks every 2 s).
const catchUpSlack = 2 * time.Second

// AddCatchUp counts a bait guard that woke at at, late by late, with the
// stall it woke late because of, and says which (nil: none, so it's a late
// wake of its own: AddLateWake). That is a stall that began before the
// guard woke and hadn't ended (within catchUpSlack) when the open came: the
// whole computer, or ABA's service, stopped between the open and the
// guard's wake, and the guard caught up when it ran again.
func (st *State) AddCatchUp(at time.Time, late time.Duration) *Stall {
	open := at.Add(-late)
	for i := len(st.Stalls) - 1; i >= 0; i-- {
		s := &st.Stalls[i]
		end := s.At.Add(time.Duration(s.Seconds * float64(time.Second)))
		if !s.At.After(at) && !open.After(end.Add(catchUpSlack)) {
			s.CatchUps++
			return s
		}
	}
	return nil
}

func addKept(list []Stall, s Stall) []Stall {
	keep := list[:0]
	for _, o := range list {
		if s.At.Sub(o.At) < stallKeep {
			keep = append(keep, o)
		}
	}
	list = append(keep, s)
	if n := len(list); n > stallMax {
		list = append([]Stall(nil), list[n-stallMax:]...)
	}
	return list
}

// LateWakeCounts counts the guards that woke late since the service
// started and in the week before now.
func (st *State) LateWakeCounts(now time.Time) (sinceStart, week int) {
	for _, s := range st.LateWakes {
		if now.Sub(s.At) < stallKeep {
			week++
		}
		if !st.ServiceStarted.IsZero() && !s.At.Before(st.ServiceStarted) {
			sinceStart++
		}
	}
	return sinceStart, week
}

// StallCounts counts the stalls since the service started and in the week
// before now.
func (st *State) StallCounts(now time.Time) (sinceStart, week map[string]int) {
	sinceStart, week = map[string]int{}, map[string]int{}
	for _, s := range st.Stalls {
		if now.Sub(s.At) < stallKeep {
			week[s.Paused]++
		}
		if !st.ServiceStarted.IsZero() && !s.At.Before(st.ServiceStarted) {
			sinceStart[s.Paused]++
		}
	}
	return sinceStart, week
}

// StallSummary says the counts in a few words: "none since the service
// started; 2 in the last 7 days: 2 whole-computer pauses".
func (st *State) StallSummary(now time.Time) string {
	since, week := st.StallCounts(now)
	say := func(c map[string]int) string {
		n := c[StallComputer] + c[StallService] + c[StallUnknown]
		if n == 0 {
			return "none"
		}
		var parts []string
		for _, k := range []struct{ key, one, many string }{
			{StallComputer, "whole-computer pause", "whole-computer pauses"},
			{StallService, "pause of ABA's service alone", "pauses of ABA's service alone"},
			{StallUnknown, "can't tell what paused", "can't tell what paused"},
		} {
			switch c[k.key] {
			case 0:
			case 1:
				parts = append(parts, "1 "+k.one)
			default:
				parts = append(parts, fmt.Sprintf("%d %s", c[k.key], k.many))
			}
		}
		return fmt.Sprintf("%d (%s)", n, strings.Join(parts, ", "))
	}
	out := "since the service started " + say(since) + "; in the last 7 days " + say(week)
	if n := st.catchUps(now); n > 0 {
		out += fmt.Sprintf(" (in their catch-up %d bait guard%s woke late: counted with them)", n, plural(n))
	}
	if ls, lw := st.LateWakeCounts(now); lw > 0 {
		out += fmt.Sprintf("; bait guards that woke late: %d since the service started, %d in the last 7 days", ls, lw)
	}
	return out
}

// catchUps is how many bait guards woke late in the catch-up of the stalls
// of the week before now.
func (st *State) catchUps(now time.Time) int {
	n := 0
	for _, s := range st.Stalls {
		if now.Sub(s.At) < stallKeep {
			n += s.CatchUps
		}
	}
	return n
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
