package install

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// With real owners (an elevated administrator on Windows; Wine keeps none):
// a data folder whose settings an earlier ABA wrote (Administrators' own)
// is kept; one with a settings file made by the person's own account, as a
// program running without administrator rights would, is not (S05).
func TestGenuineDataDirOwners(t *testing.T) {
	if !appsec.IsElevated() || wintest.UnderWine() {
		t.Skip("needs an elevated administrator on Windows")
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid.String()
	const admins = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	mk := func(p, owner string, dir bool) {
		t.Helper()
		sd, err := windows.SecurityDescriptorFromString("O:" + owner + admins)
		if err != nil {
			t.Fatal(err)
		}
		sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		u := windows.StringToUTF16Ptr(p)
		if dir {
			err = windows.CreateDirectory(u, sa)
		} else {
			var h windows.Handle
			h, err = windows.CreateFile(u, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
			windows.CloseHandle(h)
		}
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	root := filepath.Join(t.TempDir(), "data")
	mk(root, "BA", true)
	mk(filepath.Join(root, "config.json"), "BA", false)
	mk(filepath.Join(root, "seal"), "BA", true)
	mk(filepath.Join(root, "seal", "config.json"), "SY", false)
	if err := genuineDataDir(root, appsec.CheckAdminOnly); err != nil {
		t.Fatalf("an earlier ABA's: %v", err)
	}
	mk(filepath.Join(root, "state.json"), me, false)
	if err := genuineDataDir(root, appsec.CheckAdminOnly); err == nil {
		t.Error("a settings file the person's account owns was used")
	}
	os.Remove(filepath.Join(root, "state.json"))
	mk(filepath.Join(root, "seal", "timed"), me, true)
	if err := genuineDataDir(root, appsec.CheckAdminOnly); err == nil {
		t.Error("a timed-trust folder the person's account owns was used")
	}
}
