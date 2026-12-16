package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

// What the Firefox wallet guard found is written to ABA's own file (owner
// only) and taken back from it after a restart; a file that isn't ABA's
// (damaged, too big, not a file) gives nothing back.
func TestFirefoxFoundKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "firefox-found.json")
	prof := filepath.Join(t.TempDir(), "abcd1234.default-release")
	const uuid = "5a9e1f2c-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
	takenBack := func() string {
		ffFoundLoadFrom(file)
		f, _ := baits.TakeFirefoxFound()
		return f.Wallets[prof][uuid]
	}
	for name, b := range map[string][]byte{"damaged": []byte(`{"wallets":{"` + prof + `":{"` + uuid + `":"MetaMask"`), "too big": []byte(`{"wallets":{"` + prof + `":{"` + uuid + `":"MetaMask"}}}` + strings.Repeat(" ", ffFoundMax))} {
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := takenBack(); got != "" {
			t.Errorf("%s: taken back %q", name, got)
		}
	}
	os.Remove(file)
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := takenBack(); got != "" {
		t.Errorf("a folder: taken back %q", got)
	}
	os.Remove(file)

	if err := ffFoundWrite(file, baits.FirefoxFound{Wallets: map[string]map[string]string{prof: {uuid: "MetaMask"}}}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("written %v", fi.Mode().Perm())
	}
	if got := takenBack(); got != "MetaMask" {
		t.Errorf("taken back %q", got)
	}
}
