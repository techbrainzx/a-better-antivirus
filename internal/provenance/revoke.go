package provenance

// Signatures cancelled after the fact.
//
// A certificate (or, on macOS, a notarisation) can be cancelled by whoever
// issued it, typically once it's found signing malware. The quick check
// ABA makes before a verdict never asks about that: it must answer at
// once and work offline. So the answer here comes from a list kept in
// memory (and the cancelled ones on disk), and anything not on it yet is
// asked about in the background, one file at a time, by the operating
// system's own check (Windows: its revocation checking of the signing
// certificate's chain; macOS: Gatekeeper's assessment, which asks Apple
// about the developer's certificate and the notarisation). ABA itself
// contacts nobody for this.
//
// The rules:
//   - Only a valid signature is asked about, and never one of the system's
//     own (Windows' catalogs, Apple's own code).
//   - Until the answer is in, the signature counts as it always did.
//   - "Couldn't ask" (offline, the system's check timing out or failing)
//     changes nothing: it's asked again later. Never a reason to freeze.
//   - "Cancelled" makes the signature not valid from then on (Result.Valid
//     false, Result.Revoked true), kept on disk across restarts: the
//     program is judged as if unsigned.
//   - Only the service turns this on (StartRevocationChecks): the command
//     line and the app answer from the plain check alone.

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"
)

// RevokedError is a cancelled signature's Result.Error.
const RevokedError = "its signature was cancelled by the issuer"

// How long an answer is kept before the same signature is asked about
// again.
const (
	recheckGood    = 24 * time.Hour
	recheckUnknown = 30 * time.Minute
)

// revokeTimeout: the system's check is given this long (it may wait on a
// server); after that the answer counts as "couldn't ask".
var revokeTimeout = 45 * time.Second

// What the system's check said.
type revAnswer int

const (
	revUnknown revAnswer = iota // couldn't ask: offline, timed out, failed
	revGood                     // not cancelled
	revRevoked                  // cancelled by the issuer
)

type revEntry struct {
	answer revAnswer
	at     time.Time
	queued bool
}

type revJob struct{ key, path, who string }

var rev struct {
	mu    sync.Mutex
	recMu sync.Mutex // one record() at a time
	on    bool
	m     map[string]revEntry
	jobs  chan revJob
	file  string
	logf  func(string, ...any)
	// check is the operating system's check (a test may stand in for it).
	check func(path string) (revAnswer, string)
	// changed is told when a signature is found cancelled (the plain
	// check's caches are dropped).
	changed func()
}

// osRevocationCheck is this system's check (nil where there's none).
var osRevocationCheck func(path string) (revAnswer, string)

// StartRevocationChecks turns the background check on (the service, once).
// file keeps the cancelled ones across restarts.
func StartRevocationChecks(file string, logf func(string, ...any)) {
	rev.mu.Lock()
	defer rev.mu.Unlock()
	if rev.on || osRevocationCheck == nil {
		return
	}
	rev.on, rev.file, rev.logf = true, file, logf
	if rev.check == nil {
		rev.check = osRevocationCheck
	}
	rev.m = map[string]revEntry{}
	if b, err := os.ReadFile(file); err == nil {
		var keys []string
		if json.Unmarshal(b, &keys) == nil {
			for _, k := range keys {
				rev.m[k] = revEntry{answer: revRevoked}
			}
		}
	}
	rev.jobs = make(chan revJob, 256)
	go revWorker(rev.jobs, rev.check)
}

// revoked says whether the signature known by key (on this system: the
// signing certificate, or the file as it is) was cancelled, and if
// nobody has asked lately, has it asked about in the background. Never
// waits on anything.
func revoked(key, path, who string) bool {
	if key == "" {
		return false
	}
	rev.mu.Lock()
	defer rev.mu.Unlock()
	if !rev.on {
		return false
	}
	e, ok := rev.m[key]
	if e.answer == revRevoked {
		return true
	}
	stale := !ok || (e.answer == revGood && time.Since(e.at) > recheckGood) || (e.answer == revUnknown && time.Since(e.at) > recheckUnknown)
	if stale && !e.queued && path != "" {
		select {
		case rev.jobs <- revJob{key, path, who}:
			e.queued = true
			rev.m[key] = e
		default: // (a full queue: asked again next time)
		}
	}
	return false
}

// check is taken once, when the worker starts (never read again
// unlocked while a restart may change it).
func revWorker(jobs <-chan revJob, check func(string) (revAnswer, string)) {
	type said struct {
		a    revAnswer
		note string
	}
	for j := range jobs {
		res := make(chan said, 1)
		go func(path string) {
			a, note := check(path)
			res <- said{a, note}
		}(j.path)
		select {
		case r := <-res:
			record(j, r.a, r.note)
		case <-time.After(revokeTimeout):
			record(j, revUnknown, "the system's check took too long")
			// (It may still answer: a "cancelled" then still counts.)
			go func(j revJob) {
				if r := <-res; r.a == revRevoked {
					record(j, revRevoked, "")
				}
			}(j)
		}
	}
}

func record(j revJob, a revAnswer, note string) {
	// One answer at a time, and the answer itself is published last: by
	// the time revoked() says "cancelled", the file that keeps it across a
	// restart is written and the log line is out (nothing of it is still
	// running when someone acts on the answer).
	rev.recMu.Lock()
	defer rev.recMu.Unlock()
	rev.mu.Lock()
	if rev.m[j.key].answer == revRevoked {
		rev.mu.Unlock()
		return
	}
	var keys []string
	if a == revRevoked {
		keys = append(keys, j.key)
		for k, e := range rev.m {
			if e.answer == revRevoked && k != j.key {
				keys = append(keys, k)
			}
		}
	}
	file, logf, changed := rev.file, rev.logf, rev.changed
	rev.mu.Unlock()
	switch a {
	case revRevoked:
		sort.Strings(keys)
		if b, err := json.Marshal(keys); err == nil && file != "" {
			writePrivate(file, b)
		}
		if logf != nil {
			logf("signature check: the signature of %s (%s) was cancelled by its issuer; it's treated as unsigned from now on", j.path, j.who)
		}
	case revUnknown:
		if logf != nil {
			logf("signature check: couldn't ask whether the signature of %s (%s) was cancelled (%s); it counts as before, and is asked about again later", j.path, j.who, note)
		}
	}
	rev.mu.Lock()
	if rev.m != nil {
		rev.m[j.key] = revEntry{answer: a, at: time.Now()}
	}
	rev.mu.Unlock()
	if a == revRevoked && changed != nil {
		changed() // (told after the answer is there to be asked)
	}
}

// writePrivate writes b to file, readable by its owner only (the service:
// administrators and the system).
func writePrivate(file string, b []byte) {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	if os.Rename(tmp, file) != nil {
		os.Remove(tmp)
	}
}

// markRevoked turns r (a valid signature) into a cancelled one.
func markRevoked(r Result) Result {
	r.Valid = false
	r.Revoked = true
	r.Error = RevokedError
	return r
}
