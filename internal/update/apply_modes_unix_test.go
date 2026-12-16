//go:build linux || darwin

package update

import (
	"os"
	"syscall"
	"testing"
)

// 2026-12-16: the service (umask 077) starts `aba update apply`; the
// v0.13.0-beta.56 it installed on v0.12.3 Macs was root's alone (0700).
// Apply must leave programs everyone can run, also over such a copy (the
// next update repairs a machine left that way).
func TestApplyUnderTheServiceUmaskLeavesProgramsEveryoneRuns(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	fakeApp(t, false) // (the app is install.InstallApp's: its own test)
	updates, _ := fakeInstall(t, 0)
	os.Chmod(cliTarget(), 0o700)
	os.Chmod(serviceTarget(), 0o700)
	if err := Apply(stage(t, updates), nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{cliTarget(), serviceTarget()} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o755 {
			t.Errorf("%s: mode %o after the update, want 755", p, got)
		}
	}
}
