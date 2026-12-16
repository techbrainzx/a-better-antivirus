package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Inner baits (an experiment: see baits/inner.go) sit inside a real app's
// own folder, Discord's login store. The app itself opening, renaming or
// deleting one is housekeeping in its own folder, never an alert: judged
// by the same owner test as the real-data guard (realOwner: its own
// program, where it installs, signed by its maker; Linux by its name
// outside the folders programs are dropped in). Anything else is judged
// like at any bait, instant freeze included.

// innerDeleteKeep is how long a delete by the app stays on record for the
// health check (InnerDeleted), which puts the bait back.
const innerDeleteKeep = time.Hour

// innerHousekeeping reports whether oa, an access to bait baitID, is the
// app an inner bait lives in, at work on it: logged, a delete noted for
// the health check, and nothing else done.
func (e *Engine) innerHousekeeping(oa *detect.Access, baitID, access string) bool {
	if !baits.IsInner(baitID) {
		return false
	}
	image := oa.Image
	if !oa.Exited {
		if live, err := e.Ops.ImagePath(oa.PID); err == nil && live != "" {
			image = live
		}
	}
	if image == "" || e.ownPID(oa.PID) {
		return false
	}
	e.mu.Lock()
	cls := e.classifierLocked(e.accountKeyLocked(baitID, false))
	e.mu.Unlock()
	ref := e.baitRef(baitID)
	ref.Path = oa.Path
	why := e.realOwner(cls, image, oa.PID, ref)
	if why == "" {
		return false
	}
	if access == "delete" {
		e.noteInnerDelete(baitID)
	}
	e.Ops.Logf("inner bait %s: %s (pid %d) %s %s: %s, housekeeping in its own folder: never an alert", baitID, image, oa.PID, innerWord(access), oa.Path, why)
	return true
}

func innerWord(access string) string {
	switch access {
	case "delete":
		return "deleted"
	case "write":
		return "changed"
	}
	return "opened"
}

func (e *Engine) noteInnerDelete(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.innerDeletes == nil {
		e.innerDeletes = map[string]time.Time{}
	}
	e.innerDeletes[id] = time.Now()
}

// InnerDeleted reports (and forgets) whether inner bait id was deleted by
// the app it lives in within the last hour: the health check then plants
// it again without an alert.
func (e *Engine) InnerDeleted(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	at, ok := e.innerDeletes[id]
	delete(e.innerDeletes, id)
	return ok && time.Since(at) < innerDeleteKeep
}
