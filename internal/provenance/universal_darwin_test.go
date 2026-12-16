package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A program with code for two processors is only what both halves are.
// A file whose Apple-chip half is a real developer's program and whose
// Intel half is anyone's code (it runs when the Intel half is asked for:
// arch -x86_64) is not that developer's: not valid, no name, nothing
// kept. On a file and as an app's main program. Real universal programs,
// thin ones and Apple's own still count.
func TestEveryHalfOfAUniversalProgramIsChecked(t *testing.T) {
	for _, tool := range []string{"/usr/bin/lipo", "/usr/bin/codesign", "/usr/bin/ditto"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	const real = "/Applications/Firefox.app/Contents/MacOS/pingsender" // (Mozilla's, Developer ID, x86_64 + arm64)
	const app = "/Applications/AltTab.app"                             // (a small Developer ID universal app)
	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
	}
	// Anyone's Intel code, signed ad hoc (no certificate, no keychain).
	other := filepath.Join(dir, "other")
	run("/usr/bin/lipo", "-thin", "x86_64", "/bin/ls", "-output", other)
	run("/usr/bin/codesign", "-f", "-s", "-", other)

	if _, err := os.Stat(real); err != nil {
		t.Skip("no Firefox here")
	}
	thin := filepath.Join(dir, "thin")
	run("/usr/bin/lipo", "-thin", "arm64", real, "-output", thin)
	mixed := filepath.Join(dir, "mixed")
	run("/usr/bin/lipo", "-create", thin, other, "-output", mixed)
	copyOf := filepath.Join(dir, "pingsender")
	run("/usr/bin/ditto", real, copyOf)

	for _, p := range []string{mixed} {
		r, _ := check(p)
		if r.Valid || r.Signer != "" {
			t.Errorf("a real developer's half with anyone's other half: %+v", r)
		}
		if r := Verify(p); r.Valid || r.Signer != "" {
			t.Errorf("Verify: %+v", r)
		}
	}
	// ABA opened the mixed file; codesign is shown the real universal one
	// in its place (a folder swapped right after the open): every slice of
	// the opened file must be what was checked.
	t.Cleanup(func() { afterOpen = nil })
	prog, d1, d2 := twoFolders(t, mixed, copyOf, false)
	afterOpen = func(string) { swapDirs(t, d1, d2) }
	r, key := check(prog)
	afterOpen = nil
	if r.Valid || key != "" {
		t.Errorf("the opened mixed file took the real one's answer: %+v (kept: %v)", r, key != "")
	}

	for _, p := range []string{copyOf, thin, "/bin/ls", "/usr/bin/true"} {
		if r := checkOnly(p); !r.Valid {
			t.Errorf("%s: a real program no longer counts: %+v", p, r)
		}
	}

	if _, err := os.Stat(app); err != nil {
		t.Skip("no AltTab here")
	}
	good := filepath.Join(dir, "good", filepath.Base(app))
	bad := filepath.Join(dir, "bad", filepath.Base(app))
	run("/usr/bin/ditto", app, good)
	run("/usr/bin/ditto", app, bad)
	main := filepath.Join(bad, "Contents", "MacOS", "AltTab")
	arm := filepath.Join(dir, "alt-arm64")
	run("/usr/bin/lipo", "-thin", "arm64", main, "-output", arm)
	run("/usr/bin/lipo", "-create", arm, other, "-output", main)
	if r := VerifyBundle(bad); r.Valid {
		t.Errorf("an app whose main program has anyone's Intel half: %+v", r)
	}
	if r := VerifyBundle(good); !r.Valid {
		t.Errorf("a real universal app no longer counts: %+v", r)
	}
}
