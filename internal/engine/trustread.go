package engine

// The one chain of ABA's own that reads the login keychain (macOS): the
// privacy watch reads the person's own trusted certificates with
// `launchctl asuser <uid> /usr/bin/sudo -n -u #<uid> /usr/bin/security
// dump-trust-settings` (launchctl becomes sudo, the same process; sudo
// starts security). security goes through the person's login keychain to
// name the certificates. The final Mac run, 2026-12-15: ABA froze it, with
// a critical alert about itself.
//
// Only that read is let go, and only the login keychain's: never a bait,
// a decoy or another store, and never anything else the chain might start
// (trustread_darwin.go). This is not "ABA's own" (own.go), which stays the
// service and what it registers there. Elsewhere nothing is registered.

import (
	"path/filepath"
	"sync"
	"time"
)

type trustBook struct {
	mu    sync.Mutex
	procs map[ownKey]time.Time
}

// trustForget: how long an ended chain is still known (events about it can
// arrive late).
const trustForget = 2 * time.Minute

// RegisterTrustRead records that the service just started the trust-read
// chain as pid (started at ct). Only macOS's probe calls it.
func (e *Engine) RegisterTrustRead(pid uint32, ct int64) {
	if pid == 0 || ct == 0 {
		return
	}
	e.trustRd.mu.Lock()
	defer e.trustRd.mu.Unlock()
	if e.trustRd.procs == nil {
		e.trustRd.procs = map[ownKey]time.Time{}
	}
	now := time.Now()
	for k, at := range e.trustRd.procs {
		if now.Sub(at) > trustForget {
			delete(e.trustRd.procs, k) // (one every 15 minutes: a handful at most)
		}
	}
	e.trustRd.procs[ownKey{pid, ct}] = now
}

// trustStarted reports whether the service registered pid (started at ct)
// as the trust-read chain. The start may come from another source than
// the one registered (the service reads the running process's; once it
// has ended, the record of process starts keeps the time of the event
// that told of it), so it needs only be within trustNear of it. Mac look
// on 4h, line 5: ABA's own look was "noted (warn)" every time but the
// first after the service started.
func (e *Engine) trustStarted(pid uint32, ct int64) bool {
	if pid == 0 || ct == 0 {
		return false
	}
	e.trustRd.mu.Lock()
	defer e.trustRd.mu.Unlock()
	for k := range e.trustRd.procs {
		if d := k.ct - ct; k.pid == pid && d <= trustNear && d >= -trustNear {
			return true
		}
	}
	return false
}

// trustNear: how far apart two starts of the same process may be told
// (macOS create times: microseconds). Another process given the same
// number within it would have to start within a fraction of a second of
// the one registered, which had to end first.
const trustNear = 250_000

// trustRegistered lists the starts registered for pid (for the log).
func (e *Engine) trustRegistered(pid uint32) []int64 {
	e.trustRd.mu.Lock()
	defer e.trustRd.mu.Unlock()
	var out []int64
	for k := range e.trustRd.procs {
		if k.pid == pid {
			out = append(out, k.ct)
		}
	}
	return out
}

// trustArgs: args is the command line of one of the two looks at trusted
// certificates ABA runs: the person's own (`security dump-trust-settings`,
// under the registered chain: direct false), or the whole Mac's (`security
// dump-trust-settings -d`, which the service starts itself and registers
// as it is: direct true). Re-check of the final candidate on the Mac, row 1:
// the whole Mac's look went through the login keychain too, and was only
// "noted (warn)", one step from an alert about ABA itself.
func trustArgs(args []string, direct bool) bool {
	if len(args) < 2 || filepath.Base(args[0]) != "security" || args[1] != "dump-trust-settings" {
		return false
	}
	if direct {
		return len(args) == 3 && args[2] == "-d"
	}
	return len(args) == 2
}
