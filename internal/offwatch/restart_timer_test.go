package offwatch

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestRestartGraceSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if waitForRestart(time.Time{}) {
			t.Fatal("unscheduled restart")
		}
		for _, tc := range []struct{ before, want time.Duration }{
			{-time.Minute, 0},
			{-time.Minute + time.Nanosecond, 5 * time.Second},
			{0, 5 * time.Second},
			{time.Minute, 65 * time.Second},
			{time.Hour, 105 * time.Second},
		} {
			now := time.Now()
			again := waitForRestart(now.Add(tc.before))
			if again != (tc.want > 0) || time.Since(now) != tc.want {
				t.Fatalf("due in %v: recheck %v after %v", tc.before, again, time.Since(now))
			}
		}
	})
}
