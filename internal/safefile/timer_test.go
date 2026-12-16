package safefile

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestBoundedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		start := time.Now()
		v, skip := BoundedWhy(time.Minute, func() int { <-gate; return 10 })
		close(gate)
		synctest.Wait()
		if v != 0 || skip != SkipSlow || time.Since(start) != time.Minute {
			t.Fatal("unavailable file did not time out")
		}
		v, skip = BoundedWhy(time.Minute, func() int { return 20 })
		if v != 20 || skip != "" || time.Since(start) != time.Minute {
			t.Fatal("a late result leaked into the next read")
		}
	})
}
