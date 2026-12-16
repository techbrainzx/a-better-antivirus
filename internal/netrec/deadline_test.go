package netrec

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestCatchUpDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New()
		r.now = func() time.Time { return at(20) }
		release := make(chan struct{})
		rounds := 0
		r.Began(at(0), func(time.Duration) bool { rounds++; <-release; return true })
		start := time.Now()
		early := r.catchUp.through(at(19), time.Minute)
		close(release)
		synctest.Wait()
		if early || time.Since(start) != time.Minute || !r.catchUp.through(at(19), time.Minute) || rounds != 1 {
			t.Fatal("one timeout should leave the round available to later callers")
		}
	})
}

func TestRecordCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		loss, prune := recordTickers()
		defer loss.Stop()
		defer prune.Stop()

		for _, tc := range []struct {
			ticker *time.Ticker
			every  time.Duration
		}{
			{loss, 5 * time.Second}, {prune, 10 * time.Minute},
		} {
			for n := 1; n <= 2; n++ {
				if d := (<-tc.ticker.C).Sub(start); d != time.Duration(n)*tc.every {
					t.Fatalf("tick %d at %v for %v", n, d, tc.every)
				}
			}
		}
	})
}
