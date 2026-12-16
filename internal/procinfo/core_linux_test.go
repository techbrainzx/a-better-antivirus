package procinfo

import (
	"os"
	"testing"
)

// systemd's own processes (init, journald, logind, each person's systemd
// --user) are never frozen or ended, whatever tree they're found in
// (Windows' version, PC round 4: csrss, winlogon and dwm frozen with a
// hidden Edge). A compositor isn't: a stealer's own headless one is frozen
// with it.
func TestLinuxCoreProcessesAreNeverTouched(t *testing.T) {
	for img, want := range map[string]bool{
		"/usr/lib/systemd/systemd":          true,
		"/lib/systemd/systemd-logind":       true,
		"/usr/lib/systemd/systemd-journald": true,
		"/usr/bin/systemd-inhibit":          true,
		"/home/sam/.cache/systemd":          false,
		"/tmp/systemd-update":               false,
		"/usr/bin/gnome-shell":              false,
		"/usr/bin/weston":                   false,
	} {
		if coreImage(img) != want {
			t.Errorf("%s: core %v", img, !want)
		}
	}
	if !coreProcess(1) || !Critical(1) || coreProcess(uint32(os.Getpid())) {
		t.Fatal("init, or this test")
	}
}
