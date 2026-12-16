package provenance

// Who made a running program on macOS: the code the kernel runs for it, not
// whatever file is at its name now. The kernel keeps, for every process,
// the fingerprint of the code it runs (its CDHash: the hash of the
// signature's code directory, which covers every page of the code, its
// identifier and its team), whether that code still matches its signature
// (CS_VALID), and its team and identifier. The file at the program's name
// is only taken for it when its own signature has that very fingerprint.

import (
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Code is what the kernel says about a process's running code.
type Code struct {
	// Known: the kernel answered (for this very process: not one that
	// had its PID before or after).
	Known bool
	// CDHash: the running code's fingerprint, hex ("" if it has none:
	// unsigned).
	CDHash string
	Flags  uint32 // the kernel's code-signing flags (CS_*)
	// Platform: part of macOS (Apple's own code, the kernel says).
	Platform          bool
	TeamID, SigningID string
}

// Kernel code-signing flag (as csops and Endpoint Security give it).
const csPlatformBinary = 0x04000000 // CS_PLATFORM_BINARY

// ForRunning says who made the code a process runs, path being its name
// and started when it started (zero: not known). code is what the kernel
// said about it (code.Known false: it couldn't say, the process having
// exited, say); file checks the file at path (Verify, bounded).
//
//   - The kernel's own answers stand first: code that doesn't match its
//     signature, ad-hoc code, Apple's own. A file at path nothing vouches
//     for is taken at its word (it vouches for nothing).
//   - The running code's own signature where it was checked before (by its
//     fingerprint: see keepCode), say while it was still at that name
//     before an update put another version there.
//   - The file at path when its signature has the running code's
//     fingerprint: it is the code running.
//   - Otherwise the file at path, if it is the same program by the same
//     developer (team and identifier both the kernel's): a program updated
//     while it runs. Anything else: Replaced, never the file's signer.
//
// When the kernel couldn't say, the file at path stands, unless it changed
// after the program started (its change time, which only the kernel sets):
// then it isn't what started (Replaced).
func ForRunning(path string, code Code, started time.Time, file func() Result) Result {
	if !code.Known {
		r := file()
		if r.Valid && !started.IsZero() && changedSince(path, started) {
			return Replaced()
		}
		return r
	}
	switch {
	case code.Flags&csValid == 0:
		return Result{Error: "no valid signature"}
	case code.Flags&csAdhoc != 0:
		return Result{Error: "ad-hoc signature (no developer)"}
	case code.Platform || code.Flags&csPlatformBinary != 0:
		return Result{Signed: true, Valid: true, Signer: AppleSigner, ID: code.SigningID}
	}
	want := strings.ToLower(code.CDHash)
	if want != "" {
		if r, ok := byCDHash(want); ok {
			return r // (the running code's own signature, checked before)
		}
	}
	f := file()
	if !f.Valid {
		// (Nothing vouches for the file at its name: saying so vouches for
		// nothing. Ad-hoc code the linker signed carries no ad-hoc flag in
		// the kernel: its file says what it is.)
		return f
	}
	if want != "" && hasString(strings.Fields(f.cdhashes), want) {
		return f
	}
	if f.Valid && code.TeamID != "" && code.TeamID == f.team && code.SigningID != "" && code.SigningID == f.ID {
		return f
	}
	return Replaced()
}

// changedSince reports whether the file at path changed (or arrived there:
// made, linked, renamed into place) after t, by its change time. (Not a
// folder above it renamed: the file itself doesn't change with that.)
func changedSince(path string, t time.Time) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return time.Unix(st.Ctimespec.Unix()).After(t)
}

// codes keeps, by fingerprint, what the signature of code checked before
// said: the same fingerprint is the same code (every page of it, its
// identifier and team), wherever its file went since.
var (
	codesMu sync.Mutex
	codes   = map[string]codeEntry{}
)

type codeEntry struct {
	r         Result
	path, key string // where it was checked, as it was then (for the cancellation check)
	at        time.Time
}

// codesFor is how long a fingerprint's answer is kept.
const codesFor = 24 * time.Hour

// keepCode keeps r, the check of the file at path (in the state key), under
// each of its fingerprints.
func keepCode(r Result, path, key string) {
	if r.cdhashes == "" {
		return
	}
	codesMu.Lock()
	defer codesMu.Unlock()
	if len(codes) > 4096 {
		codes = map[string]codeEntry{}
	}
	for _, h := range strings.Fields(r.cdhashes) {
		codes[h] = codeEntry{r: r, path: path, key: key, at: time.Now()}
	}
}

// byCDHash is what was found about the code with fingerprint h, if it was
// checked lately.
func byCDHash(h string) (Result, bool) {
	codesMu.Lock()
	e, ok := codes[h]
	codesMu.Unlock()
	if !ok || time.Since(e.at) > codesFor {
		return Result{}, false
	}
	return withRevocation(e.r, e.path, e.key), true
}

func hasString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
