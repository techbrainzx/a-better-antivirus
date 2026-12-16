package safefile

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// signedOf finds a file with extension ext under root that Windows says is
// signed (a decoy), or "".
func signedOf(root, ext string) string {
	found := ""
	n := 0
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if found != "" || n > 4000 {
			return filepath.SkipAll
		}
		if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(p), ext) {
			return nil
		}
		n++
		if provenance.Verify(p).Valid {
			found = p
		}
		return nil
	})
	return found
}

func decoys() map[string]string {
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0`
	return map[string]string{
		".ps1": signedOf(ps, ".ps1"), ".psm1": signedOf(ps, ".psm1"), ".psd1": signedOf(ps, ".psd1"),
		".vbs": signedOf(`C:\Windows\System32`, ".vbs"), ".js": signedOf(`C:\Windows\System32`, ".js"),
		".wsf": signedOf(`C:\Windows\System32`, ".wsf"), ".dll": `C:\Windows\System32\kernel32.dll`,
	}
}

// Checking a file's signature through its handle reads the file it's open
// as, never the file at its name now, for scripts too (PowerShell, Windows
// Script Host: their checkers take the handle). An unsigned file is
// opened, renamed away, and a signed one put at its old name: "signed"
// from the handle would mean the checker went by the name.
func TestVerifyHandleByName(t *testing.T) {
	dir := t.TempDir()
	for ext, decoy := range decoys() {
		if decoy == "" {
			t.Logf("%s: no signed file to try with on this PC", ext)
			continue
		}
		p := filepath.Join(dir, "x"+ext)
		write(t, p, "unsigned "+ext+"\r\n")
		u, _ := windows.UTF16PtrFromString(p)
		h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p, p+".away"); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(decoy)
		write(t, p, string(b))
		r := provenance.VerifyHandle(p, h, 1<<20)
		windows.CloseHandle(h)
		byName := r.Valid
		t.Logf("%s: checked through the handle, the result is the %s (valid=%v signer=%q err=%q)", ext,
			map[bool]string{true: "SIGNED DECOY AT ITS NAME: the checker reads by name", false: "file the handle has"}[byName], r.Valid, r.Signer, r.Error)
		if byName {
			t.Errorf("%s: the signature checker read the file at its name, not the handle", ext)
		}
	}
}
