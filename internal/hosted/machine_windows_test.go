package hosted

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On a real Windows: names are looked up in System32 and the folder it runs
// in, a COM object's DLL comes from the registry.
func TestMachine(t *testing.T) {
	dir := t.TempDir()
	dll := filepath.Join(dir, "lab.dll")
	if err := os.WriteFile(dll, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	r32 := `C:\Windows\System32\rundll32.exe`
	got := Machine(r32, `rundll32.exe lab.dll,Start`, dir, "", true)
	if got == nil || !strings.EqualFold(got.Path, dll) || got.Missing || got.Entry != "Start" {
		t.Fatalf("relative: %+v", got)
	}
	got = Machine(r32, `rundll32.exe shell32.dll,Control_RunDLL desk.cpl`, dir, "", true)
	if got == nil || got.Kind != KindCPL || !strings.EqualFold(got.Path, `C:\Windows\System32\desk.cpl`) {
		t.Fatalf("control panel: %+v", got)
	}
	// Shell's "This PC" object, registered on every Windows (a DLL in System32).
	got = Machine(r32, `rundll32.exe -sta {20D04FE0-3AEA-1069-A2D8-08002B30309D}`, dir, "", true)
	if got == nil || got.Kind != KindCOM || got.Missing || !strings.EqualFold(filepath.Dir(got.Path), `C:\Windows\System32`) {
		t.Fatalf("COM: %+v", got)
	}
	got = Machine(r32, `rundll32.exe \\127.0.0.1\c$\x.dll,S`, dir, "", true)
	if got == nil || !got.Remote {
		t.Fatalf("UNC: %+v", got)
	}
}
