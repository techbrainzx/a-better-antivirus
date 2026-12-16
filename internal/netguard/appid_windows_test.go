package netguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// windowsAppID is Windows' own helper for a program's WFP app ID, which ABA
// doesn't ship (see appIDFor). Only the tests call it, to check that ABA's
// name for a program is the one WFP itself uses.
func windowsAppID(t *testing.T, file string) string {
	t.Helper()
	proc := windows.NewLazySystemDLL("fwpuclnt.dll").NewProc("FwpmGetAppIdFromFileName0")
	freeMem := windows.NewLazySystemDLL("fwpuclnt.dll").NewProc("FwpmFreeMemory0")
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	var blob *struct {
		Size uint32
		Data *uint16
	}
	if r, _, _ := proc.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob))); r != 0 {
		t.Fatalf("FwpmGetAppIdFromFileName0(%s): %v", file, syscall.Errno(r))
	}
	defer freeMem.Call(uintptr(unsafe.Pointer(&blob)))
	return windows.UTF16ToString(unsafe.Slice(blob.Data, blob.Size/2))
}

func TestAppIDIsWindowsOwn(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	files := []string{self, filepath.Join(os.Getenv("SystemRoot"), `System32\svchost.exe`), filepath.Join(os.Getenv("SystemRoot"), "explorer.exe")}
	// The same program by its 8.3 short name, where the drive keeps those.
	if p, err := windows.UTF16PtrFromString(self); err == nil {
		buf := make([]uint16, 1024)
		if n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			files = append(files, windows.UTF16ToString(buf[:n]))
		}
	}
	for _, f := range files {
		got, err := appIDFor(f)
		if err != nil {
			t.Fatalf("appIDFor(%s): %v", f, err)
		}
		// What ABA asked Windows for before: its helper, given the long
		// name (handed a short name it keeps it, and WFP never matches).
		if want := windowsAppID(t, paths.Long(f)); got != want {
			t.Errorf("appIDFor(%s)\n got %q\nwant %q (Windows' own)", f, got, want)
		}
		t.Logf("%s -> %s", f, got)
	}
}

func TestAppIDMissingFile(t *testing.T) {
	if _, err := appIDFor(filepath.Join(t.TempDir(), "gone.exe")); err == nil {
		t.Error("an app ID for a file that doesn't exist")
	}
}

// A program on another computer: its app ID is made from its path, never
// by opening it (Windows would sign in there as this computer).
func TestNetworkAppID(t *testing.T) {
	for in, want := range map[string]string{
		`\\Server\Share\Dir\App.exe`:        `\device\mup\server\share\dir\app.exe`,
		`\\?\UNC\Server\Share\App.exe`:      `\device\mup\server\share\app.exe`,
		`\Device\Mup\Server\Share\App.exe`:  `\device\mup\server\share\app.exe`,
		`\\host@SSL\DavWWWRoot\tools\x.exe`: `\device\mup\host@ssl\davwwwroot\tools\x.exe`,
		`\\10.0.0.5@8080\DavWWWRoot\x.exe`:  `\device\mup\10.0.0.5@8080\davwwwroot\x.exe`,
	} {
		got, ok := networkAppID(in)
		if !ok || got != want {
			t.Errorf("networkAppID(%s) = %q %v, want %q", in, got, ok, want)
		}
		if id, err := appIDFor(in); err != nil || id != want {
			t.Errorf("appIDFor(%s) = %q %v", in, id, err)
		}
	}
	for _, in := range []string{`C:\Windows\explorer.exe`, `\\.\pipe\x`, `\\?\C:\x.exe`, `\Device\HarddiskVolume3\x.exe`, `\\`} {
		if got, ok := networkAppID(in); ok {
			t.Errorf("networkAppID(%s) = %q", in, got)
		}
	}
}

// The same as Windows' own helper makes for a program on a share (here
// this PC's own administrative share, over the loopback, when it's on).
func TestNetworkAppIDIsWindowsOwn(t *testing.T) {
	share := `\\127.0.0.1\C$\Windows\explorer.exe`
	if _, err := os.Stat(share); err != nil {
		t.Skipf("no administrative share here: %v", err)
	}
	got, _ := networkAppID(share)
	if want := windowsAppID(t, share); got != want {
		t.Errorf("got %q, Windows' own %q", got, want)
	}
}

// ABA's own program is named the plain way: through a junction (Program
// Files moved to another drive), it's still found, and named as Windows
// names it.
func TestSelfAppIDThroughAJunction(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o755)
	exe := filepath.Join(real, "aba.exe")
	b, _ := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), `System32\whoami.exe`))
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, real).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	via := filepath.Join(link, "aba.exe")
	if _, err := appIDFor(via); err == nil {
		t.Log("(the safe route followed the junction?)")
	}
	if err := PrepareSelf(via); err != nil {
		t.Fatalf("PrepareSelf through a junction: %v", err)
	}
	got, err := selfAppID(via)
	if want := windowsAppID(t, paths.Long(exe)); err != nil || got != want { // (TEMP can be an 8.3 name: see TestAppIDIsWindowsOwn)
		t.Errorf("selfAppID = %q %v, want %q", got, err, want)
	}
}

// With every look taken, a program is still named for the firewall, from
// its path alone: the same name as Windows' own for a plain long path.
func TestDriveAppID(t *testing.T) {
	self, _ := os.Executable()
	got, ok := driveAppID(paths.Long(self))
	if want := windowsAppID(t, paths.Long(self)); !ok || got != want {
		t.Errorf("driveAppID = %q %v, want %q", got, ok, want)
	}
	stuck := make(chan struct{})
	for safefile.Go(func() { <-stuck }) {
	}
	id, err := appIDFor(paths.Long(self))
	close(stuck)
	if err != nil || id != got {
		t.Errorf("appIDFor with every look taken: %q %v", id, err)
	}
	for _, p := range []string{`\\server\share\x.exe`, `relative\x.exe`, `C:`} {
		if id, ok := driveAppID(p); ok {
			t.Errorf("driveAppID(%s) = %q", p, id)
		}
	}
}
