package offwatch

import (
	"testing"
	"time"
)

// The system's own clocks can be read here: time since the computer started,
// with and without sleep, the first never less than the second, both moving.
func TestClockNow(t *testing.T) {
	a := ClockNow()
	if a.Up <= 0 || a.Awake <= 0 || a.Awake > a.Up+time.Second {
		t.Fatalf("clock %+v", a)
	}
	time.Sleep(20 * time.Millisecond)
	if b := ClockNow(); b.Up <= a.Up || b.Awake <= a.Awake {
		t.Fatalf("not moving: %+v then %+v", a, b)
	}
	if bt := BootTime(); !bt.IsZero() {
		if d := time.Since(bt) - a.Up; d > 2*time.Minute || d < -2*time.Minute {
			t.Fatalf("boot time %v and the clock's %v disagree", bt, a.Up)
		}
	}
}
