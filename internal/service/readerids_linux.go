package service

import (
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
)

// readerIDs holds a hold (fanwatch.Handle) on each process that opened a
// bait, by its number and start time, while ABA judges what it did: with
// it, "is the process with this number still that one?" has an exact
// answer. A start time alone doesn't give one on Linux: it's counted in
// 10 ms steps, and a reader that quits can hand its number to another
// program within one (test 2026-12-10: sleep got cat's number 4.7 ms after
// cat quit, and was named, frozen and cut off as the reader).
var readerIDs = &readerSet{m: map[uint32]readerID{}}

type readerSet struct {
	mu sync.Mutex
	m  map[uint32]readerID
}

type readerID struct {
	h     *fanwatch.Handle
	ct    int64
	until time.Time
}

const (
	readerIDFor = 10 * time.Minute // longer than any judging, frozen or not
	maxReaderID = 256              // bait opens: few; past this, the oldest go
)

// keep holds on to the reader with number pid that started at ct (its
// own copy of h).
func (r *readerSet) keep(pid uint32, ct int64, h *fanwatch.Handle) {
	if h == nil || ct == 0 {
		return
	}
	d, err := h.Dup()
	if err != nil {
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for p, id := range r.m {
		if now.After(id.until) {
			id.h.Close()
			delete(r.m, p)
		}
	}
	if old, ok := r.m[pid]; ok {
		old.h.Close()
	}
	for len(r.m) >= maxReaderID {
		var first uint32
		var at time.Time
		for p, id := range r.m {
			if at.IsZero() || id.until.Before(at) {
				first, at = p, id.until
			}
		}
		r.m[first].h.Close()
		delete(r.m, first)
	}
	r.m[pid] = readerID{h: d, ct: ct, until: now.Add(readerIDFor)}
}

// quit reports whether the reader that had number pid and started at ct
// is known to have quit (so a process with that number and start time now
// is another one). false when ABA holds no reader by that number and start.
func (r *readerSet) quit(pid uint32, ct int64) bool {
	r.mu.Lock()
	id, ok := r.m[pid]
	r.mu.Unlock()
	return ok && id.ct == ct && !id.h.Alive()
}

// readerQuit: see readerSet.quit.
func readerQuit(pid uint32, ct int64) bool { return readerIDs.quit(pid, ct) }
