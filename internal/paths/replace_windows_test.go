package paths

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// A settings file an administrator writes is the Administrators group's,
// even when Windows would make it the administrator's own ("default
// owner: object creator"): the data folder's checks keep nothing else.
func TestPrivateFileOwnedByAdministrators(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() || wintest.UnderWine() {
		t.Skip("needs an elevated administrator on Windows (Wine keeps no owners)")
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	sd, _ := windows.SecurityDescriptorFromString("O:" + tu.User.Sid.String() + "D:(A;;FA;;;SY)(A;;FA;;;BA)")
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(tmp), windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(h)
	dest := filepath.Join(dir, "config.json")
	if err := replacePrivateFile(tmp, dest); err != nil {
		t.Fatal(err)
	}
	got, err := windows.GetNamedSecurityInfo(dest, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if o, _, _ := got.Owner(); o == nil || !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Errorf("owner %v", o)
	}
	os.Remove(dest)
}
