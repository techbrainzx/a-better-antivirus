package offwatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

const (
	HangLimit    = 5 * time.Minute
	HungAfter    = 10 * time.Minute
	HangRestarts = 3
	// HowHung: running but not responding (told by the stop check, or when
	// the service started again after ending itself or being ended).
	HowHung = "hung"
	// HowStuck: stuck again after HangRestarts restarts in the last hour,
	// so left as it is (open), until it responded again (To).
	HowStuck = "stuck"
)

// HangFile is where the restarts for a hang are counted (only
// administrators can write there).
func HangFile() string { return filepath.Join(paths.DataDir(), "hangs.json") }

// HangTryFile is where the stop check's tries to end a hung service that
// didn't end it are counted: never restarts (endHung).
func HangTryFile() string { return filepath.Join(paths.DataDir(), "hang-tries.json") }

func readHangs(file string, now time.Time) []time.Time {
	var all, out []time.Time
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, &all)
	}
	for _, t := range all {
		if now.Sub(t) < time.Hour && !t.After(now.Add(time.Minute)) {
			out = append(out, t)
		}
	}
	return out
}

// HangRestartAllowed reports whether a hung service may be restarted now:
// fewer than HangRestarts in the last hour.
func HangRestartAllowed(file string, now time.Time) bool {
	return len(readHangs(file, now)) < HangRestarts
}

// NoteHangRestart records a restart for a hang at now, if one is allowed
// (HangRestartAllowed); n is how many there were in the hour, this one
// included.
func NoteHangRestart(file string, now time.Time) (allowed bool, n int) {
	hs := readHangs(file, now)
	if len(hs) >= HangRestarts {
		return false, len(hs)
	}
	return true, recordHang(file, hs, now)
}

// recordHang adds a restart for a hang at now to hs (the last hour's) in
// file, and says how many there are.
func recordHang(file string, hs []time.Time, now time.Time) int {
	hs = append(hs, now)
	b, _ := json.Marshal(hs)
	tmp := file + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, file)
	}
	return len(hs)
}

// WatchdogRestart: systemd's own watchdog ended the last run (Linux: the
// service stopped telling it it's alive, or was frozen too hard to), at
// at: counted as a restart for a hang (round 7: it wasn't, so the limit
// of HangRestarts an hour could be passed, and it was told as "something
// ended ABA"). Counted even past the limit: it happened.
func WatchdogRestart(file string, at time.Time) {
	recordHang(file, readHangs(file, at), at)
}

// lastHang is the last restart for a hang on record (zero: none).
func lastHang(file string) (last time.Time) {
	var all []time.Time
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, &all)
	}
	for _, t := range all {
		if t.After(last) {
			last = t
		}
	}
	return last
}

// hungSince reports whether a running service has given no sign of life
// for HungAfter (a: the alive file; nil: none yet, so nothing is said).
func hungSince(a *Alive, now time.Time) (time.Time, bool) {
	if a == nil || a.At.After(now) {
		return time.Time{}, false
	}
	return a.At, now.Sub(a.At) > HungAfter
}
