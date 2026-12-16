package config

import (
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// OffWatch is what package offwatch keeps in the state file: the service's
// current (or last) run, the stops ABA asked for itself, and when
// protection was off. Only the service and the check (both privileged)
// write it, through UpdateState.
type OffWatch struct {
	// Since: when the service last started; Boot: when the computer had
	// started then. With the state's Heartbeat, they tell a service that was
	// ended (no clean stop after Since, the computer never restarted) from
	// one that stopped or went down with the computer.
	Since time.Time `json:"since,omitzero"`
	Boot  time.Time `json:"boot,omitzero"`
	// Ended: when the service last stopped cleanly; Shutdown: it was the
	// computer shutting down or restarting.
	Ended    time.Time `json:"ended,omitzero"`
	Shutdown bool      `json:"shutdown,omitempty"`
	// EndedClock: the system's own clocks at Ended (they don't move when
	// the wall clock is changed, and tell sleep apart), to work out how
	// long ABA was really off when it starts again.
	EndedClock *Clock `json:"endedClock,omitempty"`
	// ShutdownKnown: this system says when it's going down (Windows,
	// Linux), so a clean stop without Shutdown wasn't the computer's: a
	// stop followed by a restart of the computer is still told.
	ShutdownKnown bool `json:"shutdownKnown,omitempty"`
	// Expect: a stop ABA asked for (an update, Setup, uninstall, a repair),
	// or the person did through `aba stop`.
	Expect *OffExpect `json:"expect,omitempty"`
	// Disabled: when the service was noticed set not to start with the
	// computer (zero: it starts with it).
	Disabled time.Time `json:"disabled,omitzero"`
	// Gaps: when protection was off, oldest first (a few weeks' worth).
	Gaps []OffGap `json:"gaps,omitempty"`
	// Told: when the last message about a stop went out (never more than
	// one in a short while, whatever happens).
	Told time.Time `json:"told,omitzero"`
	// Watched: the service has seen the stop check and the "ABA isn't
	// running" warning in place on this install, so one missing later was
	// taken away (not an install from before they existed).
	Watched bool `json:"watched,omitempty"`
}

// OffExpect is a stop that was asked for (OffWatch.Expect).
type OffExpect struct {
	Why string    `json:"why"` // StopByABA, StopForRestart or StopByPerson
	At  time.Time `json:"at"`
	// Within: ABA's own stop promises to be over (the service protecting
	// again) this long after it; one that isn't is told like any other
	// stop. Zero (a note from before): ExpectedBack(Why).
	Within time.Duration `json:"within,omitempty"`
}

// Who asked for a stop (OffExpect.Why).
const (
	StopByABA      = "aba"     // an update, Setup over the install, a repair
	StopForRestart = "restart" // `aba service restart`: stopped and started again at once
	StopByPerson   = "person"
)

// ExpectedBack is how long ABA's own stop of kind why may leave ABA off:
// generous for a slow computer (an update or Setup over the install takes
// seconds on a normal one, a restart less), and far shorter than an
// attacker needs.
func ExpectedBack(why string) time.Duration {
	switch why {
	case StopForRestart:
		return 2 * time.Minute
	case StopByPerson:
		return 0 // the person's stop lasts until they start ABA
	}
	return 4 * time.Minute
}

// Clock is a reading of the system's own clocks: Up, the time since the
// computer started, sleep included; Awake, the same without sleep. Neither
// moves when someone changes the date and time. Zero: not known.
type Clock struct {
	Up    time.Duration `json:"up"`
	Awake time.Duration `json:"awake,omitempty"`
}

// OffGap is a time protection was off.
type OffGap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to,omitzero"` // zero: still off
	// How: "stopped", "ended" (killed, or it crashed), "disabled" (set not
	// to start with the computer), "removed" (the service was taken away),
	// or "person" (`aba stop`).
	How      string `json:"how"`
	Told     bool   `json:"told,omitempty"`
	Delivery string `json:"delivery,omitempty"`
	// Off: how long ABA was off, awake time (sleep left out), when it's
	// known; Unsure: the date and time were changed meanwhile, so From
	// and To may be wrong and only "a while" can be said; Restarted: the
	// computer was restarted while ABA was off (Off unknown).
	Off       time.Duration `json:"off,omitempty"`
	Unsure    bool          `json:"unsure,omitempty"`
	Restarted bool          `json:"restarted,omitempty"`
	// ShutDown: ABA was off from From, then the computer was shut down at
	// To (macOS's own record of it): Off is that much.
	ShutDown bool `json:"shutDown,omitempty"`
	// Unended (How "stuck"): it wasn't restarted for it, because ABA's
	// tries to end it so that it starts again didn't end it.
	Unended bool `json:"unended,omitempty"`
}

// ExpectStop notes a stop asked for (why: StopByABA or StopByPerson), unless
// the person's own stop is noted already: an update or a repair after
// `aba stop` keeps it.
func (w *OffWatch) ExpectStop(why string, at time.Time) {
	if w.Expect != nil && w.Expect.Why == StopByPerson && why != StopByPerson {
		return
	}
	w.Expect = &OffExpect{Why: why, At: at, Within: ExpectedBack(why)}
}

// ExpectStop notes in the state file, before ABA stops its own service, who
// asked (package offwatch): nothing is said about ABA's own stops. Nothing
// installed yet: nothing to note.
func ExpectStop(why string) {
	if _, err := os.Stat(paths.StateFile()); err != nil {
		return
	}
	UpdateState(func(st *State) error {
		if st.Off == nil {
			st.Off = &OffWatch{}
		}
		st.Off.ExpectStop(why, time.Now())
		return nil
	})
}
