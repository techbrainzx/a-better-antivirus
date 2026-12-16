package config

import (
	"testing"
	"time"
)

func TestStallCounts(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st := &State{ServiceStarted: now.Add(-time.Hour)}
	if got := st.StallSummary(now); got != "since the service started none; in the last 7 days none" {
		t.Fatal(got)
	}
	st.AddStall(Stall{At: now.Add(-8 * 24 * time.Hour), Paused: StallService}) // dropped by the next
	st.AddStall(Stall{At: now.Add(-2 * 24 * time.Hour), Paused: StallComputer, Seconds: 16})
	st.AddStall(Stall{At: now.Add(-time.Minute), Paused: StallComputer})
	if len(st.Stalls) != 2 {
		t.Fatalf("kept %d, want the 2 of this week", len(st.Stalls))
	}
	want := "since the service started 1 (1 whole-computer pause); in the last 7 days 2 (2 whole-computer pauses)"
	if got := st.StallSummary(now); got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
	for i := 0; i < stallMax+5; i++ {
		st.AddStall(Stall{At: now, Paused: StallUnknown})
	}
	if len(st.Stalls) != stallMax {
		t.Fatalf("kept %d, want at most %d", len(st.Stalls), stallMax)
	}
}

func TestLateWakeCounts(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st := &State{ServiceStarted: now.Add(-time.Hour)}
	for i := 0; i < 9; i++ {
		st.AddLateWake(Stall{At: now.Add(-time.Minute), Seconds: 0.2})
	}
	st.AddLateWake(Stall{At: now.Add(-3 * time.Hour)})
	if s, w := st.LateWakeCounts(now); s != 9 || w != 10 {
		t.Fatalf("%d since start, %d this week", s, w)
	}
	want := "since the service started none; in the last 7 days none; bait guards that woke late: 9 since the service started, 10 in the last 7 days"
	if got := st.StallSummary(now); got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
	if st.LateWakes[0].Paused != StallLateWake {
		t.Fatal(st.LateWakes[0].Paused)
	}
}

// A guard that woke late because the whole computer (or ABA's service)
// stopped between the open and its wake is the stall's catch-up: counted
// with that stall, not as a late wake of its own. One that woke late with
// no stall around it is its own.
func TestLateWakeInAStallsCatchUp(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st := &State{ServiceStarted: now.Add(-time.Hour)}
	st.AddStall(Stall{At: now.Add(-60 * time.Second), Seconds: 53, Paused: StallComputer}) // ends at -7 s
	for _, c := range []struct {
		name   string
		at     time.Time
		late   time.Duration
		caught bool
	}{
		{"open in the pause, woke after it", now.Add(-6 * time.Second), 2 * time.Second, true},
		{"open just before the pause ended", now.Add(-5 * time.Second), 200 * time.Millisecond, true}, // open at -5.2 s: within the slack
		{"open long after the pause", now, 300 * time.Millisecond, false},
		{"woke before the stall began", now.Add(-90 * time.Second), 300 * time.Millisecond, false},
	} {
		got := st.AddCatchUp(c.at, c.late)
		if (got != nil) != c.caught {
			t.Errorf("%s: counted with a stall: %v, want %v", c.name, got != nil, c.caught)
		}
	}
	if st.Stalls[0].CatchUps != 2 {
		t.Fatalf("catch-ups %d, want 2", st.Stalls[0].CatchUps)
	}
	want := "since the service started 1 (1 whole-computer pause); in the last 7 days 1 (1 whole-computer pause) (in their catch-up 2 bait guards woke late: counted with them)"
	if got := st.StallSummary(now); got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
}
