package instant

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// On the Windows test computer, read back a temporary file's audit rule
// without disturbing its pending guard. Does not use installed bait files.
func TestInspectArmedFile(t *testing.T) {
	if err := winsec.EnablePrivilege(winsec.SeSecurityPrivilege); err != nil {
		t.Skip(err)
	}
	path := filepath.Join(t.TempDir(), "guard-check.txt")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := winsec.SetBaitAudit(path); err != nil {
		t.Fatal(err)
	}
	want, err := winsec.HasBaitAudit(path)
	if err != nil || !want {
		t.Fatalf("audit by path: %v, %v", want, err)
	}
	w := &Watcher{InspectAudit: true, Self: uint32(os.Getpid())}
	w.Sync([]string{path})
	defer w.Stop()
	end := time.Now().Add(3 * time.Second)
	for w.Armed() == 0 && time.Now().Before(end) {
		time.Sleep(time.Millisecond)
	}
	if !w.Inspect(path, func(h windows.Handle) bool {
		got, err := winsec.HasBaitAuditHandle(h)
		if err != nil || got != want {
			t.Errorf("audit by handle: %v, %v", got, err)
		}
		var info windows.ByHandleFileInformation
		return windows.GetFileInformationByHandle(h, &info) == nil && info.FileSizeLow == 4
	}) || w.Armed() != 1 {
		t.Fatal("guard unavailable after inspection")
	}
	if !w.Inspect(path, func(windows.Handle) bool { return true }) {
		t.Fatal("inspection broke the guard")
	}
	w.Release([]string{path})
	if w.Inspect(path, func(windows.Handle) bool { return true }) {
		t.Fatal("lent a released guard")
	}
}
