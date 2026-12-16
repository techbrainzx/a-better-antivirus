package offwatch

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// sim is a computer that started at boot1: the wall clock, and its own
// clocks, which a sleep and a changed date move apart.
type sim struct {
	wall      time.Time     // what the wall clock says now
	up, slept time.Duration // since boot1, and how much of it asleep
	canTell   bool
	jumped    time.Duration // how far the wall clock was moved by hand
	beat      time.Time
	beatClock *config.Clock
	boot      time.Time
}

func newSim() *sim { return &sim{wall: boot1, boot: boot1, canTell: true} }

func (s *sim) pass(d time.Duration)     { s.wall, s.up = s.wall.Add(d), s.up+d }
func (s *sim) sleep(d time.Duration)    { s.pass(d); s.slept += d }
func (s *sim) setClock(d time.Duration) { s.wall = s.wall.Add(d) }
func (s *sim) clock() config.Clock      { return config.Clock{Up: s.up, Awake: s.up - s.slept} }
func (s *sim) now() Now {
	return Now{At: s.wall, Boot: s.boot, Beat: s.beat, CanTell: s.canTell, Clock: s.clock(), BeatClock: s.beatClock}
}
func (s *sim) alive() { s.beat = s.wall; c := s.clock(); s.beatClock = &c }

// reboot: the computer starts again (after off of being off): new clocks.
func (s *sim) reboot(off time.Duration) {
	s.wall = s.wall.Add(off)
	s.boot, s.up, s.slept = s.wall, 0, 0
	s.beat, s.beatClock = time.Time{}, nil
}

func started(t *testing.T) (*sim, *config.OffWatch) {
	s := newSim()
	s.pass(time.Minute)
	w := &config.OffWatch{}
	Started(w, s.now())
	s.pass(2 * time.Hour)
	s.alive()
	return s, w
}

func TestRestartThatLeftABAOffIsToldAtTheNextStart(t *testing.T) {
	s, w := started(t)
	w.Told = s.wall.Add(-100 * time.Second) // the stop told just before (step 3b)
	w.ExpectStop(config.StopForRestart, s.wall)
	stopAt := s.wall
	StoppedNow(w, s.now(), false, true)
	s.pass(5*time.Minute + 30*time.Second)
	g := Started(w, s.now())
	if g == nil || g.How != HowStopped || !g.From.Equal(stopAt) || !g.To.Equal(s.wall) || !g.Told || g.Off != 5*time.Minute+30*time.Second || g.Unsure {
		t.Fatalf("got %+v", g)
	}
	if r := Recent(w, boot1); len(r) != 1 || !r[0].Told {
		t.Fatalf("the app's note: %+v", r)
	}
}

// ABA's own stops that end as they said are quiet; late, they're told.
func TestPromisedStops(t *testing.T) {
	for _, tc := range []struct {
		name string
		why  string
		off  time.Duration
		tell bool
	}{
		{"restart, back at once", config.StopForRestart, 8 * time.Second, false},
		{"restart on a slow computer", config.StopForRestart, 110 * time.Second, false},
		{"restart, back late", config.StopForRestart, 2*time.Minute + 10*time.Second, true},
		{"update, back in time", config.StopByABA, 3 * time.Minute, false},
		{"Setup over the install, back in time", config.StopByABA, 40 * time.Second, false},
		{"update, back late", config.StopByABA, 4*time.Minute + 30*time.Second, true},
		{"nobody's stop, a restart's moment", "", 60 * time.Second, false},
		{"nobody's stop, longer", "", 3 * time.Minute, true},
		{"the person's own stop", config.StopByPerson, 3 * time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, w := started(t)
			if tc.why != "" {
				w.ExpectStop(tc.why, s.wall)
			}
			StoppedNow(w, s.now(), false, true)
			s.pass(tc.off)
			if g := Started(w, s.now()); (g != nil) != tc.tell {
				t.Fatalf("told %+v, want told %v", g, tc.tell)
			}
		})
	}
}

// The stop check, if it's there, tells a promise not kept as soon as it's
// up, and the next start doesn't say it again.
func TestStopCheckTellsABrokenPromise(t *testing.T) {
	s, w := started(t)
	w.ExpectStop(config.StopForRestart, s.wall)
	StoppedNow(w, s.now(), false, true)
	s.pass(time.Minute)
	if g := Check(w, s.now(), NotRunning, true); g != nil {
		t.Fatalf("told within the promise: %+v", g)
	}
	if d := Due(w, s.now()); !d.Equal(s.wall.Add(time.Minute)) {
		t.Fatalf("due %v, want the promise's end", d)
	}
	s.pass(70 * time.Second)
	if g := Check(w, s.now(), NotRunning, true); g == nil || g.How != HowStopped {
		t.Fatalf("got %+v", g)
	}
	s.pass(time.Hour)
	if g := Started(w, s.now()); g != nil {
		t.Fatalf("told twice: %+v", g)
	}
}

// The computer: an ordinary restart or shutdown, and a laptop's lid, are
// never "ABA was off".
func TestComputerOffIsNotABAOff(t *testing.T) {
	t.Run("restart", func(t *testing.T) {
		s, w := started(t)
		StoppedNow(w, s.now(), true, true)
		s.reboot(2 * time.Minute)
		s.pass(40 * time.Second)
		if g := Started(w, s.now()); g != nil {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("shut down overnight", func(t *testing.T) {
		s, w := started(t)
		StoppedNow(w, s.now(), true, true)
		s.reboot(10 * time.Hour)
		s.pass(time.Minute)
		if g := Started(w, s.now()); g != nil {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("a Mac (it doesn't say it's going down)", func(t *testing.T) {
		s, w := started(t)
		StoppedNow(w, s.now(), false, false)
		s.reboot(10 * time.Hour)
		s.pass(time.Minute)
		if g := Started(w, s.now()); g != nil {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("the lid shut during ABA's restart", func(t *testing.T) {
		s, w := started(t)
		w.ExpectStop(config.StopForRestart, s.wall)
		StoppedNow(w, s.now(), false, true)
		s.pass(10 * time.Second)
		s.sleep(3 * time.Hour)
		s.pass(5 * time.Second)
		if g := Started(w, s.now()); g != nil {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("the lid shut, the service ended meanwhile", func(t *testing.T) {
		s, w := started(t)
		s.sleep(8 * time.Hour)
		s.pass(20 * time.Second)
		g := Started(w, s.now())
		if g == nil || g.How != HowEnded || g.Off != 20*time.Second {
			t.Fatalf("got %+v (the sleep counted as ABA off?)", g)
		}
	})
}

// A stop that wasn't the computer's, and then the computer restarted: told
// at the start, "until the computer was restarted".
func TestStopThenComputerRestarted(t *testing.T) {
	s, w := started(t)
	stopAt := s.wall
	StoppedNow(w, s.now(), false, true)
	s.pass(20 * time.Minute)
	s.reboot(time.Minute)
	s.pass(time.Minute)
	g := Started(w, s.now())
	if g == nil || !g.Restarted || !g.From.Equal(stopAt) || !g.Told {
		t.Fatalf("got %+v", g)
	}
	// ABA's own update, then the person restarted the computer at once.
	s, w = started(t)
	w.ExpectStop(config.StopByABA, s.wall)
	StoppedNow(w, s.now(), false, true)
	s.pass(30 * time.Second)
	s.reboot(time.Minute)
	if g := Started(w, s.now()); g != nil {
		t.Fatalf("an update then a restart told: %+v", g)
	}
}

// The date and time changed while ABA was off: the length comes from the
// system's own clock, and the message says "a while", not wrong times.
func TestClockChanged(t *testing.T) {
	s, w := started(t)
	StoppedNow(w, s.now(), false, true)
	s.pass(3 * time.Minute)
	s.setClock(48 * time.Hour)
	g := Started(w, s.now())
	if g == nil || !g.Unsure || g.Off != 3*time.Minute {
		t.Fatalf("got %+v", g)
	}
	// Moved back: a restart that came back in time is still quiet.
	s, w = started(t)
	w.ExpectStop(config.StopForRestart, s.wall)
	StoppedNow(w, s.now(), false, true)
	s.pass(15 * time.Second)
	s.setClock(-3 * time.Hour)
	if g := Started(w, s.now()); g != nil {
		t.Fatalf("got %+v", g)
	}
	// Moved on by a day during a quick restart: still quiet (the system's
	// clock says 15 seconds).
	s, w = started(t)
	w.ExpectStop(config.StopForRestart, s.wall)
	StoppedNow(w, s.now(), false, true)
	s.pass(15 * time.Second)
	s.setClock(24 * time.Hour)
	if g := Started(w, s.now()); g != nil {
		t.Fatalf("got %+v", g)
	}
}

// The restart that couldn't start ABA again says so at once; nothing says
// it twice.
func TestRestartNotBack(t *testing.T) {
	s, w := started(t)
	w.ExpectStop(config.StopForRestart, s.wall)
	stopAt := s.wall
	StoppedNow(w, s.now(), false, true)
	s.pass(40 * time.Second)
	g := NotBack(w, s.now())
	if g == nil || g.How != HowNotBack || !g.From.Equal(stopAt) || !g.Told {
		t.Fatalf("got %+v", g)
	}
	s.pass(5 * time.Minute)
	if g := Check(w, s.now(), NotRunning, true); g != nil {
		t.Fatalf("the stop check said it again: %+v", g)
	}
	s.pass(time.Hour)
	if g := Started(w, s.now()); g != nil {
		t.Fatalf("the start said it again: %+v", g)
	}
	if r := Recent(w, boot1); len(r) != 1 || r[0].How != HowNotBack || r[0].To.IsZero() {
		t.Fatalf("the app's note: %+v", r)
	}
}

// The sign of life: the alive file's, when it's later than the state's
// heartbeat and from this start of the computer.
func TestLastSign(t *testing.T) {
	hb := boot1.Add(time.Hour)
	c := config.Clock{Up: 61 * time.Minute, Awake: 61 * time.Minute}
	a := &Alive{At: boot1.Add(61 * time.Minute), Boot: boot1, Clock: c}
	if at, cl := lastSign(hb, a, boot1); !at.Equal(a.At) || cl == nil || *cl != c {
		t.Fatalf("%v %v", at, cl)
	}
	if at, cl := lastSign(hb, a, boot2); !at.Equal(hb) || cl != nil {
		t.Fatalf("another boot: %v %v", at, cl)
	}
	if at, _ := lastSign(boot1.Add(2*time.Hour), a, boot1); !at.Equal(boot1.Add(2 * time.Hour)) {
		t.Fatal("an older alive file won")
	}
	if at, cl := lastSign(hb, nil, boot1); !at.Equal(hb) || cl != nil {
		t.Fatal("no alive file")
	}
}
