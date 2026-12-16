package offwatch

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// macOS's record of each shutdown, as `last -y reboot` prints it: the
// latest one not after this start of the computer.
func TestShutdownIn(t *testing.T) {
	out := `reboot time                                Thu Dec 10 2026 10:21
shutdown time                              Thu Dec 10 2026 10:20
reboot time                                Mon Dec  7 2026 16:57
shutdown time                              Mon Dec  7 2026 16:57
reboot time                                Mon Dec  7 2026 16:19

wtmp begins Mon Dec  7 16:19:46 MST 2026
`
	loc := time.UTC
	boot := time.Date(2026, 12, 10, 10, 21, 5, 0, loc)
	if got := shutdownIn(out, boot, loc); !got.Equal(time.Date(2026, 12, 10, 10, 20, 0, 0, loc)) {
		t.Fatalf("latest shutdown before the boot: %v", got)
	}
	// One after this boot (a record from the future, a clock changed) isn't it.
	if got := shutdownIn(out, time.Date(2026, 12, 8, 9, 0, 0, 0, loc), loc); !got.Equal(time.Date(2026, 12, 7, 16, 57, 0, 0, loc)) {
		t.Fatalf("before an earlier boot: %v", got)
	}
	for _, none := range []string{"", "wtmp begins Mon Dec  7 16:19:46 MST 2026\n", "shutdown time   garbage\n"} {
		if got := shutdownIn(none, boot, loc); !got.IsZero() {
			t.Fatalf("%q: %v", none, got)
		}
	}
}

// macOS doesn't tell the service as it goes down; its record of the
// shutdown does: ABA stopped (or last seen alive) well before it was off
// until then, and the next start says so. A shutdown that stopped ABA
// itself, sleep (no record), an older record, the person's own stop and
// ABA's own that kept its promise say nothing.
func TestOffBeforeShutdown(t *testing.T) {
	day := func(h, m, s int) time.Time { return time.Date(2026, 12, 10, h, m, s, 0, time.Local) }
	oldBoot, boot := day(8, 0, 0), day(10, 21, 0)
	start := Now{At: day(10, 22, 0), Boot: boot, CanTell: true, ShutAt: day(10, 20, 0)}
	watch := func(ended time.Time, expect *config.OffExpect) *config.OffWatch {
		return &config.OffWatch{Since: day(9, 0, 0), Boot: oldBoot, Ended: ended, Expect: expect}
	}

	// Stopped at 10:00, the Mac shut down at 10:20.
	w := watch(day(10, 0, 0), nil)
	g := Started(w, start)
	if g == nil || !g.ShutDown || g.How != HowStopped || g.Off != 20*time.Minute || !g.From.Equal(day(10, 0, 0)) || !g.To.Equal(day(10, 20, 0)) {
		t.Fatalf("stopped 20 min before the shutdown: %+v", g)
	}
	// Ended (not a clean stop), last seen alive at 10:05.
	w = watch(time.Time{}, nil)
	n := start
	n.Sign = day(10, 5, 0)
	if g := Started(w, n); g == nil || !g.ShutDown || g.How != HowEnded || g.Off != 15*time.Minute {
		t.Fatalf("ended 15 min before the shutdown: %+v", g)
	}
	// Ended, but alive until the shutdown: the shutdown ended it.
	w = watch(time.Time{}, nil)
	n.Sign = day(10, 19, 30)
	if g := Started(w, n); g != nil || len(w.Gaps) != 0 {
		t.Fatalf("alive until the shutdown: %+v", g)
	}

	for _, c := range []struct {
		name string
		w    *config.OffWatch
		n    Now
	}{
		{"the shutdown stopped ABA", watch(day(10, 19, 40), nil), start},
		{"no record (sleep, or a power cut)", watch(day(10, 0, 0), nil), Now{At: start.At, Boot: boot, CanTell: true}},
		{"a record from before ABA started", watch(day(10, 0, 0), nil), Now{At: start.At, Boot: boot, CanTell: true, ShutAt: day(8, 30, 0)}},
		{"you switched it off", watch(day(10, 0, 0), &config.OffExpect{Why: config.StopByPerson, At: day(10, 0, 0)}), start},
		{"ABA's own stop, in time", watch(day(10, 16, 10), &config.OffExpect{Why: config.StopByABA, At: day(10, 16, 10), Within: 4 * time.Minute}), start},
	} {
		if g := Started(c.w, c.n); g != nil || len(c.w.Gaps) != 0 {
			t.Errorf("%s: told %+v (gaps %+v)", c.name, g, c.w.Gaps)
		}
	}
	// ABA's own stop that didn't keep its promise: told.
	w = watch(day(10, 10, 0), &config.OffExpect{Why: config.StopByABA, At: day(10, 10, 0), Within: 4 * time.Minute})
	if g := Started(w, start); g == nil || !g.ShutDown || g.Off != 10*time.Minute {
		t.Fatalf("ABA's own stop, 10 min before the shutdown: %+v", g)
	}
	// Where the system says when it goes down (Windows, Linux), its record
	// isn't the way.
	w = watch(day(10, 0, 0), nil)
	w.ShutdownKnown = true
	if g := Started(w, start); g == nil || g.ShutDown || !g.Restarted {
		t.Fatalf("Windows/Linux: %+v", g)
	}
}
