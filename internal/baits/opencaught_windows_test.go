package baits

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The person's own files are read through junctions (a redirected AppData,
// a browser profile moved to another drive): the catalog's reads of a
// browser's Local State still work. What a caught program chose isn't.
func TestJunctionedProfileReadButCaughtFileNot(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real User Data")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "Local State"), []byte(`{"profile":{"info_cache":{"Default":{}},"profiles_created":3}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	userData := filepath.Join(dir, "User Data")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", userData, real).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	ls, ok := readLocalState(userData)
	if !ok || ls.Profile.Created != 3 || len(ls.Profile.InfoCache) != 1 {
		t.Fatalf("Local State through a junction: %v %+v", ok, ls)
	}
	if f, err := OpenCaughtFile(filepath.Join(userData, "Local State")); err == nil {
		f.Close()
		t.Fatal("a caught program's file was opened through a junction")
	}
}
