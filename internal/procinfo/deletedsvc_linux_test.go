package procinfo

import (
	"os"
	"os/exec"
	"testing"
)

// Live (root, privileged container): a system service with a private view of
// the disk (ProtectSystem, PrivateTmp…) whose library an update deleted is
// not running injected code: the deleted file is root's, on the system disk.
func TestUpgradedLibraryInAPrivateViewIsNotForeignLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare")
	}
	mapFilesReadable(t)
	lib := "/usr/lib/libaba-test-svc.so.1.0"
	rootFile(t, lib, []byte("code"))
	cmd := startMapper(t, lib, []string{unshare, "-m", "--propagation", "private"})
	if sameView(uint32(cmd.Process.Pid)) {
		t.Skip("this system doesn't let the test make a private view")
	}
	os.Remove(lib)
	if f, found := ForeignCode(uint32(cmd.Process.Pid)); found {
		t.Fatalf("a library an update deleted, under a service with a private view, counts as foreign: %s", f)
	}
}
