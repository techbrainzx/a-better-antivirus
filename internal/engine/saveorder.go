package engine

import (
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// saveOrder keeps the alert on record the newest one when copies of it
// are saved from several goroutines: a bait read joining the alert, and
// the look into its program in the background (saveCopy, the background check).
// Each copy is stamped while Engine.mu is held, as it's taken; a copy
// that reaches the disk after a newer one is dropped, so a bait line the
// newer copy had is never lost (an alert once lost one of four baits that
// way).
//
// An alert another one has taken the place of (a run that had finished,
// judged again as a sweep: the new verdict keeps the alert's ID, see
// handle's upgrade) is retired: a copy of it its background look still
// saves would put back the baits it had then.
type saveOrder struct {
	mu      sync.Mutex // held across the save, so stamps reach the disk in order
	next    uint64     // (one count for all alerts: it only grows)
	saved   map[string]uint64
	retired map[*alerts.Alert]bool // (Engine.mu)
}

// stamp is the next stamp for a copy of a, or 0 for an alert that was
// retired (save drops it). Engine.mu must be held.
func (o *saveOrder) stamp(a *alerts.Alert) uint64 {
	if o.retired[a] {
		return 0
	}
	o.next++
	return o.next
}

// retire: a is no longer the alert on record under its ID; no copy of it
// is saved from now on. Engine.mu must be held.
func (o *saveOrder) retire(a *alerts.Alert) {
	if o.retired == nil || len(o.retired) > 256 {
		o.retired = map[*alerts.Alert]bool{}
	}
	o.retired[a] = true
}

// save saves cp, the copy stamped seq, unless a newer one is saved already
// (or it's a retired alert's: seq 0).
func (o *saveOrder) save(ops Ops, cp *alerts.Alert, seq uint64) error {
	if seq == 0 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.saved == nil || len(o.saved) > 4096 {
		o.saved = map[string]uint64{} // (old alerts' stamps)
	}
	if o.saved[cp.ID] > seq {
		return nil
	}
	o.saved[cp.ID] = seq
	return ops.SaveAlert(cp)
}
