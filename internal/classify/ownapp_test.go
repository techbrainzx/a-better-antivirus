package classify

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// An app bundle's main program, not its helpers or the `code` command's
// script inside it (the Mac half of OwnApp).
func TestABundlesMainProgram(t *testing.T) {
	const app = "/Applications/Visual Studio Code.app"
	for p, want := range map[string]bool{
		app + "/Contents/MacOS/Electron":                                        true,
		"/Users/a/Applications/Visual Studio Code.app/Contents/MacOS/Code":      true,
		app + "/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper": false,
		app + "/Contents/Resources/app/bin/code":                                false,
		app + "/Contents/MacOS/sub/tool":                                        false,
		"/usr/local/bin/code":                                                   false,
	} {
		if got := bundleMain(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

// A windowed Windows program, not a console one (the Windows half).
func TestAWindowedProgramFile(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, subsystem uint16) string { return writePE(t, filepath.Join(dir, name), subsystem) }
	if !windowedPE(mk("Code.exe", 2)) {
		t.Error("a windowed program: not one")
	}
	if windowedPE(mk("tool.exe", 3)) {
		t.Error("a console program: taken for a windowed one")
	}
	txt := filepath.Join(dir, "code.cmd")
	os.WriteFile(txt, []byte("@echo off\r\n"), 0o644)
	if windowedPE(txt) {
		t.Error("a batch file: taken for a windowed program")
	}
}

// writePE writes a minimal Windows program file at p, built for subsystem
// (2: windowed, 3: console).
func writePE(t *testing.T, p string, subsystem uint16) string {
	t.Helper()
	b := make([]byte, 0x80+4+20+240)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	coff := b[0x84:]
	binary.LittleEndian.PutUint16(coff[0:], 0x8664) // amd64
	binary.LittleEndian.PutUint16(coff[16:], 240)   // optional header size
	opt := coff[20:]
	binary.LittleEndian.PutUint16(opt[0:], 0x20b) // PE32+
	binary.LittleEndian.PutUint16(opt[68:], subsystem)
	binary.LittleEndian.PutUint32(opt[108:], 16) // data directories (16 × 8 bytes: the rest of the 240)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
