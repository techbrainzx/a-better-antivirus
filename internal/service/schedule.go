package service

import (
	"context"
	"sync"
	"time"
)

// The main loop keeps ownership of these tickers. There is no separate timer
// goroutine that could run housekeeping while the service is shutting down.
func serviceTickers() (health, beat *time.Ticker) {
	return time.NewTicker(healthEvery), time.NewTicker(time.Minute)
}

// scheduled runs a job after the initial delay. Each completed job supplies
// the delay to the next run, or zero to finish. No overlap or catch-up runs.
func scheduled(ctx context.Context, first time.Duration, job func() time.Duration) {
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		next := job()
		if next <= 0 {
			return
		}
		timer.Reset(next)
	}
}

const (
	iconEvery     = 3 * time.Second
	upstreamEvery = 5 * time.Second
	watchdogEvery = 5 * time.Second
)

// pollNow samples on startup and on a fixed cadence thereafter. A slow
// sample never overlaps another. Shutdown wins over a queued tick.
func pollNow(ctx context.Context, every time.Duration, sample func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for ctx.Err() == nil {
		sample()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// auditEvery is how often watchAudit looks at the audit policy: a quick
// question to Windows, so often that switching it off to read your real
// data unheard leaves seconds, not the health check's minutes.
const auditEvery = 5 * time.Second

const (
	elevationEvery   = 15 * time.Second
	startRecordRetry = time.Minute
)

// pollWhile waits for the first tick or an explicit request, then samples
// serially until the watch has ended. A request keeps the regular cadence.
func pollWhile(done <-chan struct{}, every time.Duration, kick <-chan struct{}, sample func() bool) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		case <-kick:
		}
		if !sample() {
			return
		}
	}
}

// The Windows desktop reader shares a helper during a burst of starts.
// The caller holds mu while resetting or stopping the timer. A callback
// already waiting on mu must not stop the next read's helper.
type readerIdle struct{ timer *time.Timer }

func (idle *readerIdle) stop() {
	if idle.timer != nil {
		idle.timer.Stop()
		idle.timer = nil
	}
}

func (idle *readerIdle) reset(mu *sync.Mutex, expire func()) {
	idle.stop()
	var timer *time.Timer
	timer = time.AfterFunc(time.Minute, func() {
		mu.Lock()
		defer mu.Unlock()
		if idle.timer == timer {
			idle.timer = nil
			expire()
		}
	})
	idle.timer = timer
}

// Rate limit a Windows runtime repair before trying any changes.
const (
	repairEvery   = 20 * time.Second
	repairPerHour = 6
)

type repairWindow struct{ runs []time.Time }

func (w *repairWindow) allow(now time.Time) bool {
	recent := w.runs[:0]
	for _, at := range w.runs {
		if now.Sub(at) < time.Hour {
			recent = append(recent, at)
		}
	}
	w.runs = recent
	if n := len(recent); n >= repairPerHour || n > 0 && now.Sub(recent[n-1]) < repairEvery {
		return false
	}
	w.runs = append(w.runs, now)
	return true
}
