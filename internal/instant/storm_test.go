package instant

import (
	"strings"
	"testing"
	"time"
)

// Answers made slow by one program's threads are never taken for a slow PC:
// however slow and however many, the guards keep judging every open in
// full, and the program is named once a minute.
func TestWaveNeverShedsForAThreadStorm(t *testing.T) {
	c := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	var log []string
	v := newWave(c, &log)
	storm := Storm{PID: 4242, Threads: 60000}
	told := 0
	for i := 0; i < 40; i++ {
		if v.AnswerBy(20*time.Second, storm) {
			told++
		}
		if m := v.Mode(); m != Full {
			t.Fatalf("slow answer %d with pid %d running %d threads: mode %v, want full", i, storm.PID, storm.Threads, m)
		}
		c.add(5 * time.Second)
	}
	if told != 4 { // 200 s: once a minute
		t.Fatalf("named %d times in 200 s, want 4", told)
	}
	if len(log) == 0 || !strings.Contains(log[0], "pid 4242 runs 60000 threads") {
		t.Fatalf("log %q", log)
	}
	// A PC that's slow by itself still sheds.
	v.AnswerBy(9*time.Second, Storm{})
	if m := v.Mode(); m != Shed {
		t.Fatalf("a slow PC: mode %v, want shed", m)
	}
}
