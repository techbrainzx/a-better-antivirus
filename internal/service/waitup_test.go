package service

import (
	"errors"
	"testing"
	"time"
)

func TestWaitUp(t *testing.T) {
	now := time.Now()
	// Started a moment ago: waits until it has been up a second.
	var slept time.Duration
	since := now
	sleep := func(d time.Duration) { slept += d; since = since.Add(-d) } // time passing = since moving back
	if !waitUp(func() (bool, time.Time, error) { return true, since, nil }, 10*time.Second, sleep) {
		t.Fatal("a watcher that just started never counted as up")
	}
	if slept < 800*time.Millisecond || slept > 1400*time.Millisecond {
		t.Errorf("waited %v for a watcher started just now (want about a second)", slept)
	}
	// Not running yet, then running.
	calls := 0
	slept = 0
	up := func() (bool, time.Time, error) {
		calls++
		if calls < 5 {
			return false, time.Time{}, errors.New("starting")
		}
		return true, now.Add(-time.Minute), nil
	}
	if !waitUp(up, 10*time.Second, func(d time.Duration) { slept += d }) || slept != 4*200*time.Millisecond {
		t.Errorf("starting watcher: slept %v, calls %d", slept, calls)
	}
	// Already up a while: no wait at all.
	slept = 0
	if !waitUp(func() (bool, time.Time, error) { return true, now.Add(-time.Hour), nil }, 10*time.Second, func(d time.Duration) { slept += d }) || slept != 0 {
		t.Errorf("settled watcher: slept %v", slept)
	}
	// Never comes up: gives up after max.
	slept = 0
	if waitUp(func() (bool, time.Time, error) { return false, time.Time{}, nil }, 2*time.Second, func(d time.Duration) { slept += d }) || slept != 2*time.Second {
		t.Errorf("dead watcher: slept %v, want 2s and false", slept)
	}
}
