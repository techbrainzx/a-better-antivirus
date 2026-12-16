package classify

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// An app in its own right on Windows: a signed windowed program installed
// where only an administrator puts programs. Never one in a folder you can
// write to (Temp, Downloads, AppData: a signed copy there would get a
// fresh look per copy), never one of Windows' own programs outside the
// Windows folder, renamed or not (wscript, mshta run what they're given).
func TestAWindowsAppInItsOwnRight(t *testing.T) {
	root := t.TempDir()
	c := &Classifier{Env: Env{WinDir: filepath.Join(root, "Windows"), WinTemp: filepath.Join(root, "Windows", "Temp"),
		ProgramFiles: filepath.Join(root, "Program Files"), ProgramData: filepath.Join(root, "ProgramData")}}
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	win := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows", Catalog: true}
	maker := provenance.Result{Signed: true, Valid: true, Signer: "Some Maker Ltd"}
	pf, user := c.Env.ProgramFiles, filepath.Join(root, "Users", "labuser")
	for _, tc := range []struct {
		name      string
		image     string
		subsystem uint16
		sig       provenance.Result
		want      bool
	}{
		{"VS Code installed for everyone", filepath.Join(pf, "Microsoft VS Code", "Code.exe"), 2, ms, true},
		{"a console program installed for everyone", filepath.Join(pf, "Tool", "tool.exe"), 3, maker, false},
		{"unsigned", filepath.Join(pf, "Tool", "app.exe"), 2, provenance.Result{}, false},
		{"a signed windowed program in Temp", filepath.Join(user, "AppData", "Local", "Temp", "viewer.exe"), 2, maker, false},
		{"VS Code installed just for you (AppData: a folder you can write to)", filepath.Join(user, "AppData", "Local", "Programs", "Microsoft VS Code", "Code.exe"), 2, ms, false},
		{"a renamed copy of wscript in Downloads", filepath.Join(user, "Downloads", "invoice.exe"), 2, win, false},
		{"a renamed copy of mshta in Program Files", filepath.Join(pf, "Helper", "helper.exe"), 2, win, false},
		{"wscript by its name in Program Files", filepath.Join(pf, "Helper", "wscript.exe"), 2, maker, false},
	} {
		writePE(t, tc.image, tc.subsystem)
		if got := c.OwnApp(tc.image, tc.sig); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
