package update

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestFireNow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// One failed attempt, a second failure, a successful retry and a
		// release without a desktop app. No download or installation.
		waits := []time.Duration{2 * time.Minute, time.Hour, 2 * time.Hour, time.Hour}
		start := time.Now()
		calls, installed := 0, 0
		keepApp(t.Context(), "test", t.Logf, func() { installed++ }, func() (bool, error) {
			if calls >= len(waits) || time.Since(start) != waits[calls] {
				t.Fatalf("unexpected check %d after %v", calls, time.Since(start))
			}
			calls++
			start = time.Now()
			switch calls {
			case 1, 2:
				return false, errors.New("offline")
			case 3:
				return true, nil
			default:
				return false, errNoApp
			}
		})
		if calls != len(waits) || installed != 1 {
			t.Fatalf("%d checks, %d installed callbacks", calls, installed)
		}
	})
}
