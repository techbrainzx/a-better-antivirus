package offwatch

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

var (
	boot1 = time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	boot2 = boot1.Add(6 * time.Hour)
)

// running is a record of a service that started at boot1+1m and beat until
// beat.
func running(beat time.Time) (*config.OffWatch, time.Time) {
	w := &config.OffWatch{}
	Started(w, Now{At: boot1.Add(time.Minute), Boot: boot1})
	return w, beat
}

func at(d time.Duration) time.Time { return boot1.Add(d) }

func TestStopsThatAreTold(t *testing.T) {
	t.Run("stopped by someone and left off", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Stopped(w, at(time.Hour), false)
		if g := Check(w, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true); g != nil {
			t.Fatalf("told within a restart's moment: %+v", g)
		}
		g := Check(w, Now{At: at(time.Hour + 2*time.Minute), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true)
		if g == nil || g.How != HowStopped || !g.From.Equal(at(time.Hour)) || !g.Told {
			t.Fatalf("got %+v", g)
		}
		if g := Check(w, Now{At: at(2 * time.Hour), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true); g != nil {
			t.Fatalf("told twice about one stop: %+v", g)
		}
		// Started again: the note says from when to when.
		if g := Started(w, Now{At: at(3 * time.Hour), Boot: boot1, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("starting again told: %+v", g)
		}
		r := Recent(w, at(0))
		if len(r) != 1 || !r[0].From.Equal(at(time.Hour)) || !r[0].To.Equal(at(3*time.Hour)) {
			t.Fatalf("note: %+v", r)
		}
	})
	t.Run("ended, and started again by the system", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		g := Started(w, Now{At: at(time.Hour + 10*time.Second), Boot: boot1, Beat: beat, CanTell: true})
		if g == nil || g.How != HowEnded || !g.From.Equal(beat) || !g.To.Equal(at(time.Hour+10*time.Second)) {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("ended and not started again", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		g := Check(w, Now{At: at(time.Hour + 3*time.Minute), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true)
		if g == nil || g.How != HowStopped || !g.From.Equal(beat) {
			t.Fatalf("got %+v", g)
		}
		// Started again later: one stop, one message.
		if g := Started(w, Now{At: at(2 * time.Hour), Boot: boot1, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("told twice: %+v", g)
		}
	})
	t.Run("set not to start with the computer", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		n := Now{At: at(time.Hour), Boot: boot1, Beat: beat, CanTell: true}
		if g := Check(w, n, Running, false); g == nil || g.How != HowDisabled {
			t.Fatalf("got %+v", g)
		}
		n.At = at(2 * time.Hour)
		if g := Check(w, n, Running, false); g != nil {
			t.Fatalf("told twice: %+v", g)
		}
		Check(w, n, Running, true) // set back
		n.At = at(3 * time.Hour)
		if g := Check(w, n, Running, false); g == nil {
			t.Fatal("set not to start again, not told")
		}
	})
	t.Run("disabled, then the computer restarted", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Stopped(w, at(5*time.Hour), true)
		n := Now{At: boot2.Add(2 * time.Minute), Boot: boot2, Beat: beat, CanTell: true}
		if g := Check(w, n, NotRunning, false); g != nil {
			t.Fatalf("told while the computer was starting: %+v", g)
		}
		n.At = boot2.Add(6 * time.Minute)
		if g := Check(w, n, NotRunning, false); g == nil || !g.From.Equal(boot2) {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("removed", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		if g := Check(w, Now{At: at(2 * time.Hour), Boot: boot1, Beat: beat, CanTell: true}, Removed, false); g == nil || g.How != HowRemoved {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("an update that left ABA off", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		Stopped(w, at(time.Hour), false)
		n := Now{At: at(time.Hour + 3*time.Minute), Boot: boot1, Beat: beat, CanTell: true}
		if g := Check(w, n, NotRunning, true); g != nil {
			t.Fatalf("told during an update: %+v", g)
		}
		n.At = at(time.Hour + 4*time.Minute + time.Second) // past its promise (config.ExpectedBack)
		if g := Check(w, n, NotRunning, true); g == nil || g.How != HowStopped {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("the person's own stop, told calmly", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		n := Now{At: at(time.Hour), Boot: boot1, Beat: beat, CanTell: true}
		if g := Person(w, n); g == nil || g.How != HowPerson {
			t.Fatalf("got %+v", g)
		}
		Expect(w, config.StopByABA, n.At) // svcctl's own note keeps the person's
		Stopped(w, n.At, false)
		n.At = at(5 * time.Hour)
		if g := Check(w, n, NotRunning, true); g != nil {
			t.Fatalf("the person's stop told as someone else's: %+v", g)
		}
		if g := Started(w, Now{At: at(6 * time.Hour), Boot: boot1, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("got %+v", g)
		}
		if r := Recent(w, at(0)); len(r) != 1 || r[0].How != HowPerson || !r[0].To.Equal(at(6*time.Hour)) {
			t.Fatalf("note: %+v", r)
		}
	})
}

func TestStopsThatStaySilent(t *testing.T) {
	t.Run("shutdown and start again", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Stopped(w, at(5*time.Hour), true)
		// The check on the way down, and while the computer starts again.
		for _, n := range []Now{
			{At: at(5*time.Hour + 2*time.Minute), Boot: boot1, Beat: beat, CanTell: true},
			{At: boot2.Add(time.Minute), Boot: boot2, Beat: beat, CanTell: true},
		} {
			if g := Check(w, n, NotRunning, true); g != nil {
				t.Fatalf("told: %+v", g)
			}
		}
		if g := Started(w, Now{At: boot2.Add(time.Minute), Boot: boot2, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("told: %+v", g)
		}
		if r := Recent(w, at(0)); len(r) != 0 {
			t.Fatalf("note: %+v", r)
		}
	})
	t.Run("the computer went down without a clean stop", func(t *testing.T) {
		w, beat := running(at(5 * time.Hour))
		if g := Started(w, Now{At: boot2.Add(time.Minute), Boot: boot2, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("told: %+v", g)
		}
	})
	t.Run("sleep", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		// Asleep for hours: the service's process never ended.
		if g := Check(w, Now{At: at(9 * time.Hour), Boot: boot1, Beat: beat, CanTell: true}, Running, true); g != nil {
			t.Fatalf("told: %+v", g)
		}
	})
	t.Run("ABA's update or Setup", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		Stopped(w, at(time.Hour), false)
		if g := Check(w, Now{At: at(time.Hour + 3*time.Minute), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true); g != nil {
			t.Fatalf("told: %+v", g)
		}
		if g := Started(w, Now{At: at(time.Hour + 4*time.Minute), Boot: boot1, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("told: %+v", g)
		}
		if r := Recent(w, at(0)); len(r) != 0 {
			t.Fatalf("note: %+v", r)
		}
	})
	t.Run("an update that ended the old service", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		if g := Started(w, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: beat, CanTell: true}); g != nil {
			t.Fatalf("told: %+v", g)
		}
	})
	t.Run("uninstalling", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		if g := Check(w, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: beat, CanTell: true}, Removed, false); g != nil {
			t.Fatalf("told: %+v", g)
		}
	})
	t.Run("a quick restart by hand", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Stopped(w, at(time.Hour), false)
		if g := Check(w, Now{At: at(time.Hour + 30*time.Second), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true); g != nil {
			t.Fatalf("told: %+v", g)
		}
		Started(w, Now{At: at(time.Hour + 40*time.Second), Boot: boot1, Beat: beat, CanTell: true})
		if r := Recent(w, at(0)); len(r) != 0 {
			t.Fatalf("note: %+v", r)
		}
	})
	t.Run("nothing on record yet", func(t *testing.T) {
		if g := Check(&config.OffWatch{}, Now{At: at(time.Hour), Boot: boot1, CanTell: true}, NotRunning, true); g != nil {
			t.Fatalf("told: %+v", g)
		}
		if g := Started(&config.OffWatch{}, Now{At: at(time.Hour), Boot: boot1, CanTell: true}); g != nil {
			t.Fatalf("told: %+v", g)
		}
	})
}

// Ended again and again: one message, and the app's note has them all.
func TestNeverAStorm(t *testing.T) {
	w, _ := running(at(time.Hour))
	told := 0
	for i := 0; i < 20; i++ {
		start := at(time.Hour + time.Duration(i)*30*time.Second)
		if g := Started(w, Now{At: start, Boot: boot1, Beat: start.Add(-10 * time.Second), CanTell: true}); g != nil {
			told++
		}
	}
	if told != 1 {
		t.Fatalf("told %d times", told)
	}
	if r := Recent(w, at(0)); len(r) != 20 {
		t.Fatalf("note has %d", len(r))
	}
}

func TestLocalNote(t *testing.T) {
	w, beat := running(at(time.Hour))
	if g := Started(w, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: beat}); g != nil {
		t.Fatalf("unexpected delivery: %+v", g)
	}
	r := Recent(w, at(0))
	if len(r) != 1 || r[0].Told || r[0].How != HowEnded {
		t.Fatalf("note: %+v", r)
	}
}

func TestKeepsAFewWeeks(t *testing.T) {
	w, _ := running(at(time.Hour))
	w.Gaps = []config.OffGap{{From: at(-40 * 24 * time.Hour), To: at(-40*24*time.Hour + time.Hour), How: HowStopped}}
	Stopped(w, at(2*time.Hour), false)
	Started(w, Now{At: at(2 * time.Hour), Boot: boot1})
	if len(w.Gaps) != 0 {
		t.Fatalf("kept %+v", w.Gaps)
	}
}

// The ways a program with administrator rights could make its own stop look
// like one of the silent ones: each is told now (hardening-2b).
func TestStopsThatCantHideAsSilentOnes(t *testing.T) {
	t.Run("stopped while the stop check was gone, started again later", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Stopped(w, at(time.Hour), false)
		// Nobody looked meanwhile (the check was removed first).
		g := Started(w, Now{At: at(time.Hour + 20*time.Minute), Boot: boot1, Beat: beat, CanTell: true})
		if g == nil || g.How != HowStopped || !g.From.Equal(at(time.Hour)) || !g.To.Equal(at(time.Hour+20*time.Minute)) || !g.Told {
			t.Fatalf("got %+v", g)
		}
		if r := Recent(w, at(0)); len(r) != 1 || r[0].How != HowStopped {
			t.Fatalf("note: %+v", r)
		}
	})
	t.Run("local history retains the event", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Stopped(w, at(time.Hour), false)
		if g := Started(w, Now{At: at(time.Hour + 20*time.Minute), Boot: boot1, Beat: beat}); g != nil {
			t.Fatalf("unexpected send: %+v", g)
		}
		if r := Recent(w, at(0)); len(r) != 1 || r[0].Told {
			t.Fatalf("note: %+v", r)
		}
	})
	t.Run("ABA asked to note a stop, and was stopped another way later", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		Stopped(w, at(time.Hour+3*time.Minute), false) // not the stop that note was for
		if w.Expect != nil {
			t.Fatal("a stale note still covers a later stop")
		}
		g := Check(w, Now{At: at(time.Hour + 5*time.Minute), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true)
		if g == nil || g.How != HowStopped || !g.From.Equal(at(time.Hour+3*time.Minute)) {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("ABA's own stop kept off for long, then started again", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		Stopped(w, at(time.Hour), false)
		g := Started(w, Now{At: at(time.Hour + 12*time.Minute), Boot: boot1, Beat: beat, CanTell: true})
		if g == nil || g.How != HowStopped || !g.From.Equal(at(time.Hour)) {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("ABA's own stop kept off, looked at by the check", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Expect(w, config.StopByABA, at(time.Hour))
		Stopped(w, at(time.Hour), false)
		if g := Check(w, Now{At: at(time.Hour + 6*time.Minute), Boot: boot1, Beat: beat, CanTell: true}, NotRunning, true); g == nil {
			t.Fatal("an ABA stop left off for 6 minutes wasn't told")
		}
	})
	t.Run("the person's own stop stays calm", func(t *testing.T) {
		w, beat := running(at(time.Hour))
		Person(w, Now{At: at(time.Hour), Boot: boot1, Beat: beat, CanTell: true})
		Stopped(w, at(time.Hour+10*time.Minute), false) // (an old note: still the person's)
		if w.Expect == nil {
			t.Fatal("the person's note was dropped")
		}
	})
}

// The stop check looks again when the stop is a restart's moment old, not
// a whole moment after it first looked: every stop is said within about
// two minutes, however late the check saw it.
func TestDue(t *testing.T) {
	w, beat := running(at(time.Hour))
	Stopped(w, at(time.Hour), false)
	n := Now{At: at(time.Hour + 50*time.Second), Boot: boot1, Beat: beat, CanTell: true}
	if g := Check(w, n, NotRunning, true); g != nil {
		t.Fatalf("told within a restart's moment: %+v", g)
	}
	if d := Due(w, n); !d.Equal(at(time.Hour + grace)) {
		t.Fatalf("due %v", d)
	}
	// Ended (no clean stop): from its last sign of life.
	w2, _ := running(at(time.Hour))
	if d := Due(w2, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: at(time.Hour)}); !d.Equal(at(time.Hour + grace)) {
		t.Fatalf("due %v", d)
	}
	// ABA's own stop: looked at again once its promise is up.
	Expect(w2, config.StopByABA, at(time.Hour+time.Minute))
	if d := Due(w2, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: at(time.Hour)}); !d.Equal(at(time.Hour + 5*time.Minute)) {
		t.Fatalf("due %v", d)
	}
	Expect(w2, config.StopForRestart, at(time.Hour+time.Minute))
	if d := Due(w2, Now{At: at(time.Hour + time.Minute), Boot: boot1, Beat: at(time.Hour)}); !d.Equal(at(time.Hour + 3*time.Minute)) {
		t.Fatalf("due %v", d)
	}
	// The person's: nothing to wait for.
	Expect(w2, config.StopByPerson, at(time.Hour+time.Minute))
	if d := Due(w2, Now{At: at(time.Hour + 2*time.Minute), Boot: boot1, Beat: at(time.Hour)}); !d.IsZero() {
		t.Fatalf("due %v", d)
	}
}

// The stop check or the warning taken away while ABA runs: told, unless it
// was never in place on this install yet (an update from before them) or
// ABA's own update or Setup is at work.
func TestUnwatched(t *testing.T) {
	w, _ := running(at(time.Hour))
	if Unwatched(w, at(time.Hour), false) {
		t.Fatal("an install that never had them told as tampering")
	}
	if Unwatched(w, at(time.Hour), true) || !w.Watched {
		t.Fatal("in place: noted")
	}
	if !Unwatched(w, at(2*time.Hour), false) {
		t.Fatal("taken away: not told")
	}
	if Unwatched(w, at(2*time.Hour+time.Minute), false) {
		t.Fatal("told again a minute later (it couldn't be put back)")
	}
	if Unwatched(w, at(2*time.Hour+2*time.Minute), true) || !Unwatched(w, at(2*time.Hour+3*time.Minute), false) {
		t.Fatal("put back, then taken away again: not told")
	}
	Unwatched(w, at(2*time.Hour+4*time.Minute), true)
	Expect(w, config.StopByABA, at(3*time.Hour))
	if Unwatched(w, at(3*time.Hour+time.Minute), false) {
		t.Fatal("told during ABA's own update")
	}
}
