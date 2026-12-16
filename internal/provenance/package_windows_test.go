package provenance

import (
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Both functions must be found, or every Store app's file is unsigned:
// GetStagedPackageOrigin was once looked up in kernel32.dll, which doesn't
// export it (B10).
func TestPackageFunctionsAreFound(t *testing.T) {
	for _, p := range []*windows.LazyProc{procGetStagedPackagePathByFullName, procGetStagedPackageOrigin} {
		if err := p.Find(); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
}

var procGetPackagesByPackageFamily = kernelbase.NewProc("GetPackagesByPackageFamily")

// installedPackage is the full name of a package of family installed for
// the current user, or "".
func installedPackage(t *testing.T, family string) string {
	t.Helper()
	fam, _ := windows.UTF16PtrFromString(family)
	var count, bufLen uint32
	r, _, _ := procGetPackagesByPackageFamily.Call(uintptr(unsafe.Pointer(fam)), uintptr(unsafe.Pointer(&count)), 0, uintptr(unsafe.Pointer(&bufLen)), 0)
	if windows.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER || count == 0 || bufLen == 0 {
		return ""
	}
	names := make([]*uint16, count)
	buf := make([]uint16, bufLen)
	r, _, _ = procGetPackagesByPackageFamily.Call(uintptr(unsafe.Pointer(fam)), uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&names[0])), uintptr(unsafe.Pointer(&bufLen)), uintptr(unsafe.Pointer(&buf[0])))
	if r != 0 || count == 0 {
		return ""
	}
	return windows.UTF16PtrToString(names[0])
}

// A Store app that came with Windows (Notepad, Calculator…) is vouched
// for by its package: Microsoft Corporation. Skipped where none is
// installed for this user (Windows Server, a SYSTEM account).
func TestInboxStoreAppIsSignedByItsPackage(t *testing.T) {
	for _, family := range []string{"Microsoft.WindowsNotepad_8wekyb3d8bbwe", "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
		"Microsoft.WindowsStore_8wekyb3d8bbwe", "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"} {
		full := installedPackage(t, family)
		if full == "" {
			continue
		}
		fp, _ := windows.UTF16PtrFromString(full)
		root := stagedPath(fp)
		if root == "" || !strings.Contains(strings.ToLower(root), `\windowsapps\`) {
			continue
		}
		var origin uint32
		procGetStagedPackageOrigin.Call(uintptr(unsafe.Pointer(fp)), uintptr(unsafe.Pointer(&origin)))
		if !originVouches(origin) {
			t.Logf("%s: origin %d (not from the Store or Windows here)", full, origin)
			continue
		}
		if got := packageSignerOf(root, full); got != "Microsoft Corporation" {
			t.Fatalf("packageSignerOf(%s) = %q, want Microsoft Corporation", root, got)
		}
		res, ok := verifyPackage(filepath.Join(root, "AppxManifest.xml"))
		if !ok || !res.Signed || !res.Valid || res.Signer != "Microsoft Corporation" || res.Package != full {
			t.Fatalf("verifyPackage = %+v, %v", res, ok)
		}
		return
	}
	t.Skip("no Store app from Windows installed for this user")
}
