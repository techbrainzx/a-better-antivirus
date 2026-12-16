package classify

// ABA's own first sight of a program, as the floor under its file's times
// (package firstseen): whoever can write a file can set its times back,
// so a rule that is gentle with a program for having been where it is
// for days asks how long ABA has seen this very file run, and takes the
// shorter of the two.

import (
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Floor is what ABA saw run (firstseen.Store): when it first saw this very
// file at path run (Unsigned), or a program at path that signer signs
// (Signed). Now for one never seen.
type Floor interface {
	Unsigned(path string) time.Time
	Signed(path, signer string) time.Time
}

type floorBox struct{ f Floor }

var floor atomic.Pointer[floorBox]

// SetFloor gives the rules ABA's record of what it saw run (nil: none, the
// file's times alone, as in tests and quick looks). undo puts back what
// was there.
func SetFloor(f Floor) (undo func()) {
	old := floor.Load()
	if f == nil {
		floor.Store(nil)
	} else {
		floor.Store(&floorBox{f})
	}
	return func() { floor.Store(old) }
}

// Arrival is when the program at path arrived as far as any rule may
// believe: the later of when its file's times say (stamp; zero: not
// known, which stays not known) and when ABA first saw it run (by its
// signer when sig is valid, else this very file). Unchanged without a
// floor.
func Arrival(path string, sig provenance.Result, stamp time.Time) time.Time {
	b := floor.Load()
	if b == nil || stamp.IsZero() {
		return stamp
	}
	var seen time.Time
	if sig.Valid && sig.Signer != "" {
		seen = b.f.Signed(path, sig.Signer)
	} else {
		seen = b.f.Unsigned(path)
	}
	if seen.After(stamp) {
		return seen
	}
	return stamp
}

// FirstSeen is when ABA first saw a program at path that signer signs run
// (an update in place by the same signer keeps it: firstseen.Signed), and
// when ABA's record of what it saw run began (zero when the record can't
// say). ok false without a record (tests, quick looks): nothing is known
// to be new then.
func FirstSeen(path, signer string) (seen, began time.Time, ok bool) {
	b := floor.Load()
	if b == nil || path == "" || signer == "" {
		return time.Time{}, time.Time{}, false
	}
	seen = b.f.Signed(path, signer)
	if r, has := b.f.(interface{ Began() time.Time }); has {
		began = r.Began()
	}
	return seen, began, true
}

// FirstSeenFile is FirstSeen for a program with no valid signature: when
// ABA first saw this very file at path run, and when its record began.
func FirstSeenFile(path string) (seen, began time.Time, ok bool) {
	b := floor.Load()
	if b == nil || path == "" {
		return time.Time{}, time.Time{}, false
	}
	seen = b.f.Unsigned(path)
	if r, has := b.f.(interface{ Began() time.Time }); has {
		began = r.Began()
	}
	return seen, began, true
}
