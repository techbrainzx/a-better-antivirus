//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"time"
)

// lastChange: the latest of a file's last-write and change times. The
// change time is the system's to set (any write, rename or change of
// owner moves it to now), so a date set back still shows here.
func lastChange(path string, fi os.FileInfo) time.Time {
	at := fi.ModTime()
	if st, err := fileStamps(path); err == nil && st.ctime.After(at) {
		at = st.ctime
	}
	return at
}

// startupSpools are the places, beyond the start-up entries, where a
// program can be set to start later without an entry of its own: at jobs,
// and systemd's transient timers and units (systemd-run).
func startupSpools() []string {
	dirs := []string{"/var/at/jobs", "/var/spool/cron/atjobs", "/var/spool/at", "/run/systemd/transient"}
	// Each person's own (systemd-run --user, round 7).
	user, _ := filepath.Glob(filepath.Join(runUser, "*", "systemd", "transient"))
	return append(dirs, user...)
}

// runUser holds each signed-in person's runtime folder (a variable for
// tests).
var runUser = "/run/user"

// startupFiles: none beyond startupSpools and the start-up look (shell
// profiles are in that look on macOS and Linux).
func startupFiles() []string { return nil }
