package service

// One look at a file at a time: asked about the same file again while a
// look is under way (every bait a program reads asks about its file), ABA
// waits for that look instead of starting another, so a file that never
// answers holds one of safefile's slots, not all of them.

import (
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// flight is one look under way.
type flight struct {
	done    chan struct{}
	started time.Time
	v       any
	busy    bool // never started: safefile had no slot
}

var (
	flightsMu sync.Mutex
	flights   = map[string]*flight{}
)

// once runs look for key, within d; or, when a look for key is under way
// already, waits for that one instead (within d; at once when that one has
// been going for longer than d already: it's stuck). skip is "" with an
// answer, else safefile.SkipSlow or SkipBusy.
func once[T any](key string, d time.Duration, look func() T) (v T, skip string) {
	flightsMu.Lock()
	f := flights[key]
	if f == nil {
		f = &flight{done: make(chan struct{}), started: time.Now()}
		flights[key] = f
		flightsMu.Unlock()
		end := func() {
			flightsMu.Lock()
			delete(flights, key)
			flightsMu.Unlock()
			close(f.done)
		}
		if !safefile.Go(func() {
			defer end()
			f.v = look()
		}) {
			f.busy = true
			end()
		}
	} else {
		flightsMu.Unlock()
		if time.Since(f.started) >= d {
			d = 0
		}
	}
	select {
	case <-f.done:
	default:
		if d <= 0 {
			return v, safefile.SkipSlow
		}
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-f.done:
		case <-t.C:
			return v, safefile.SkipSlow
		}
	}
	if f.busy {
		return v, safefile.SkipBusy
	}
	r, ok := f.v.(T)
	if !ok {
		return v, safefile.SkipCrashed // (it panicked: logged; no evidence either way)
	}
	return r, ""
}
