package instant

import (
	"strings"
	"testing"
	"time"
)

// Security review 2026-12-14, U01, the reviewer's scenario: two answers of
// 3.5 s within a minute, while no one program runs a storm of threads. When
// ABA hardly ran during them (other programs kept the processor busy), or
// the PC runs more threads than any PC needs, the guards never pause: every
// open in the next 45 s is still judged in full.
func TestWaveNeverShedsForAStarvedOrCrowdedPC(t *testing.T) {
	busy := []Busy{{PID: 6666, CPU: 3 * time.Second, Threads: 16}}
	for _, c := range []struct {
		name string
		look Look
		want Slowness
		say  string
	}{
		{"ABA starved of the processor", Look{Took: 3500 * time.Millisecond, Work: 200 * time.Millisecond, Busy: busy}, Starved, "ABA itself ran for only 200 ms"},
		{"threads spread over many programs", Look{Took: 3500 * time.Millisecond, Work: 3400 * time.Millisecond, Threads: 60000, Busy: busy}, Crowded, "60000 threads running"},
		{"even when very slow", Look{Took: 20 * time.Second, Work: time.Second, Busy: busy}, Starved, "pid 6666"},
	} {
		t.Run(c.name, func(t *testing.T) {
			clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
			var log []string
			v := newWave(clk, &log)
			shed := 0
			v.OnShed = func(ShedEvent) { shed++ }
			for i := 0; i < 2; i++ {
				if got := v.AnswerLook(c.look); got != c.want {
					t.Fatalf("answer %d taken for %v, want %v", i, got, c.want)
				}
				clk.add(2 * time.Second)
			}
			judged := 0
			for i := 0; i < 44; i++ {
				if v.Mode() == Full {
					judged++
				}
				clk.add(time.Second)
			}
			if judged != 44 || shed != 0 {
				t.Fatalf("opens judged in full over the next 44 s: %d of 44 (pauses %d)", judged, shed)
			}
			if len(log) != 1 || !strings.Contains(log[0], c.say) || !strings.Contains(log[0], "still held and judged in full") {
				t.Fatalf("log %q", log)
			}
		})
	}
}

// ABA's own look being slow (its work is most of the time) still pauses,
// is told (OnShed, OnShedEnd), and a program among the busiest at two
// pauses is named.
func TestWaveShedIsToldAndRepeatNamed(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	var log []string
	v := newWave(clk, &log)
	var evs []ShedEvent
	ended := make(chan int, 4)
	v.OnShed = func(e ShedEvent) { evs = append(evs, e) }
	v.OnShedEnd = func(n int, _ time.Duration) { ended <- n }
	slow := func(busy ...Busy) {
		v.AnswerLook(Look{Took: 9 * time.Second, Work: 8 * time.Second, Busy: busy})
	}
	slow(Busy{PID: 6666, CPU: time.Second}, Busy{PID: 812, CPU: time.Second})
	if len(evs) != 1 || len(evs[0].Repeat) != 0 {
		t.Fatalf("first pause: %+v", evs)
	}
	if on, _ := v.Shedding(); !on || v.Mode() != Shed {
		t.Fatal("not pausing after ABA's own look took 9 s")
	}
	clk.add(shedFor + time.Second)
	if v.Mode() != Full {
		t.Fatal("still pausing after shedFor")
	}
	select {
	case n := <-ended:
		if n != 1 {
			t.Fatalf("end told %d opens let go, want 1", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the end of the pause wasn't told")
	}
	clk.add(5 * time.Minute)
	slow(Busy{PID: 6666, CPU: time.Second}, Busy{PID: 900, CPU: time.Second})
	if len(evs) != 2 || len(evs[1].Repeat) != 1 || evs[1].Repeat[0].PID != 6666 {
		t.Fatalf("second pause: %+v", evs)
	}
	// Past repeatWindow, an old pause names nobody.
	clk.add(shedFor + repeatWindow)
	v.Mode()
	slow(Busy{PID: 6666, CPU: time.Second})
	if len(evs) != 3 || len(evs[2].Repeat) != 0 {
		t.Fatalf("third pause, long after: %+v", evs[2])
	}
}
