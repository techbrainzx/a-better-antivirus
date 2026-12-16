package procinfo

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// macOS's core processes are never frozen or ended, whatever tree they're
// found in (Windows' version, PC round 4: csrss, winlogon and dwm frozen
// with a hidden Edge). By the file they run, from the sealed system: the
// name alone isn't enough.
func TestMacCoreProcessesAreNeverTouched(t *testing.T) {
	for img, want := range map[string]bool{
		"/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer": true,
		"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow":     true,
		"/sbin/launchd":                                  true,
		"/usr/libexec/opendirectoryd":                    true,
		"/Users/sam/Downloads/WindowServer":              false,
		"/tmp/loginwindow":                               false,
		"/Applications/Safari.app/Contents/MacOS/Safari": false,
	} {
		if coreImage(img) != want {
			t.Errorf("%s: core %v", img, !want)
		}
	}
	if !coreProcess(1) || !Critical(1) || coreProcess(uint32(os.Getpid())) {
		t.Fatal("launchd, or this test")
	}
	// The real WindowServer and loginwindow here (only looked at).
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		t.Skip(err)
	}
	seen := 0
	for _, p := range procs {
		switch unix.ByteSliceToString(p.Proc.P_comm[:]) {
		case "WindowServer", "loginwindow":
			seen++
			if !coreProcess(uint32(p.Proc.P_pid)) {
				t.Errorf("pid %d (%s) isn't taken for macOS's own", p.Proc.P_pid, p.Proc.P_comm[:])
			}
		}
	}
	if seen == 0 {
		t.Log("no screen session here: only the files were checked")
	}
}
