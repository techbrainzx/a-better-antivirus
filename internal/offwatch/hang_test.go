package offwatch

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Round 6 (the fifth re-check's Q1): a service that runs but has stopped
// responding is noticed. No sign of life for HungAfter is a hang; it's
// restarted at most HangRestarts times an hour (never a loop), then told
// once and left as it is; a restart for a hang is told as one, not as
// "something ended ABA".

func TestHungServiceIsNoticedAndRestartedThreeTimesAnHour(t *testing.T) {
	now := at(2 * time.Hour)
	if _, hung := hungSince(&Alive{At: now.Add(-9 * time.Minute)}, now); hung {
		t.Fatal("a sign of life 9 minutes ago: hung")
	}
	if since, hung := hungSince(&Alive{At: now.Add(-11 * time.Minute)}, now); !hung || !since.Equal(now.Add(-11*time.Minute)) {
		t.Fatal("no sign of life for 11 minutes: not hung")
	}
	if _, hung := hungSince(nil, now); hung {
		t.Fatal("no alive file yet: hung")
	}

	file := filepath.Join(t.TempDir(), "hangs.json")
	for i := 1; i <= HangRestarts; i++ {
		if ok, n := NoteHangRestart(file, now.Add(time.Duration(i)*10*time.Minute)); !ok || n != i {
			t.Fatalf("restart %d: allowed %v (%d)", i, ok, n)
		}
	}
	if ok, n := NoteHangRestart(file, now.Add(35*time.Minute)); ok || n != HangRestarts || HangRestartAllowed(file, now.Add(35*time.Minute)) {
		t.Fatalf("a fourth restart in the hour: allowed %v (%d)", ok, n)
	}
	if !HangRestartAllowed(file, now.Add(71*time.Minute)) {
		t.Fatal("still refused once the first is an hour old")
	}

	// Left as it is: told once, as hung, until it starts again.
	w, beat := running(at(time.Hour))
	n := Now{At: now, Boot: boot1, Beat: beat, Sign: beat, CanTell: true}
	g := Check(w, n, Hung, true)
	if g == nil || g.How != HowStuck || !g.From.Equal(beat) || !g.To.IsZero() {
		t.Fatalf("hung: %+v", g)
	}
	if again := Check(w, Now{At: now.Add(time.Minute), Boot: boot1, Beat: beat, Sign: beat, CanTell: true}, Hung, true); again != nil {
		t.Fatalf("told twice: %+v", again)
	}

	// Round 7: it responds again by itself: the same time ends there (Home
	// then says it's watching again, not "not protecting").
	Responding(w, now.Add(5*time.Minute))
	if st := w.Gaps[len(w.Gaps)-1]; st.How != HowStuck || !st.To.Equal(now.Add(5*time.Minute)) || open(w) != nil {
		t.Fatalf("responding again: %+v", w.Gaps)
	}
	if again := Check(w, Now{At: now.Add(6 * time.Minute), Boot: boot1, Beat: beat, Sign: beat, CanTell: true}, Running, true); again != nil {
		t.Fatalf("responding again told: %+v", again)
	}

	// Restarted for a hang (by itself or the stop check): told as a hang.
	w, beat = running(at(time.Hour))
	g = Started(w, Now{At: now, Boot: boot1, Beat: beat, Hung: now.Add(-time.Second), CanTell: true})
	if g == nil || g.How != HowHung || g.To.IsZero() {
		t.Fatalf("restarted for a hang: %+v", g)
	}

	// Ended otherwise: as before.
	w, beat = running(at(time.Hour))
	if g := Started(w, Now{At: now, Boot: boot1, Beat: beat, CanTell: true}); g == nil || g.How != HowEnded {
		t.Fatalf("ended: %+v", g)
	}
	_ = config.OffGap{}
}

// Round 7 (the sixth re-check, item 4c): a run ended by systemd's own
// watchdog (Linux) is a restart for a hang: counted, even past the limit,
// and told as one when the service starts again.
func TestWatchdogRestartIsCountedAsAHang(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hangs.json")
	now := at(2 * time.Hour)
	for i := 0; i < HangRestarts; i++ {
		WatchdogRestart(file, now.Add(time.Duration(i)*time.Minute))
	}
	if HangRestartAllowed(file, now.Add(5*time.Minute)) {
		t.Fatal("three watchdog restarts this hour didn't count against the limit")
	}
	WatchdogRestart(file, now.Add(6*time.Minute))
	if got := lastHang(file); !got.Equal(now.Add(6 * time.Minute)) {
		t.Fatalf("one past the limit isn't on record: %v", got)
	}
	w, beat := running(at(time.Hour))
	g := Started(w, Now{At: now.Add(7 * time.Minute), Boot: boot1, Beat: beat, Hung: lastHang(file), CanTell: true})
	if g == nil || g.How != HowHung {
		t.Fatalf("told as: %+v", g)
	}
}
