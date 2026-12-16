package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A file swapped in between reading a signature and checking it: the
// check is of the code that was described or it fails. (Here two of
// Apple's own tools: what matters is that the description and the check are
// of one and the same code, so that no fingerprint is ever tied to another
// code's signature.) Nothing is kept for the file now at that name, nor by
// the described code's fingerprint.
func TestSwapBetweenLooksIsNotValid(t *testing.T) {
	dir := t.TempDir()
	p, other := filepath.Join(dir, "prog"), filepath.Join(dir, "other")
	if err := os.WriteFile(p, mustRead(t, "/usr/bin/true"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, mustRead(t, "/usr/bin/false"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("/usr/bin/codesign", "-dv", "--verbose=3", p).CombinedOutput()
	described := parseCodesign(string(out)).cdhash
	out, _ = exec.Command("/usr/bin/codesign", "-dv", "--verbose=3", other).CombinedOutput()
	if described == "" || described == parseCodesign(string(out)).cdhash {
		t.Skipf("no two different fingerprints to work with: %q", described)
	}
	codesMu.Lock()
	delete(codes, described)
	codesMu.Unlock()
	// (Swapped on every look: a change during one look only is looked at
	// again, TestOneChangeIsLookedAtAgain.)
	tmp := filepath.Join(dir, "tmp")
	betweenLooks = func(path string) {
		if path == p {
			os.Rename(p, tmp)
			os.Rename(other, p)
			os.Rename(tmp, other)
		}
	}
	defer func() { betweenLooks = nil }()
	if r := Verify(p); r.Valid || !r.Unknown || r.Unchecked != UncheckedChanged {
		t.Errorf("one code described, another checked, and taken as valid: %+v", r)
	}
	if _, ok := byCDHash(described); ok {
		t.Error("the described code's fingerprint was kept with another code's check")
	}
	cacheMu.Lock()
	_, kept := cache[p]
	cacheMu.Unlock()
	if kept {
		t.Error("a result was kept for the file now at that name")
	}
	// Without a swap, the same file comes out Apple's, and is kept.
	betweenLooks = nil
	if r := Verify(p); !r.Valid || r.Signer != AppleSigner {
		t.Errorf("no swap: %+v", r)
	}
}

func TestUniversalArchs(t *testing.T) {
	for out, want := range map[string]string{
		"Executable=/usr/bin/true\nFormat=Mach-O universal (x86_64 arm64e arm64e.x1)\n": "x86_64 arm64e arm64e.x1",
		"Format=app bundle with Mach-O universal (arm64e arm64e.x1)\nCDHash=aa\n":       "arm64e arm64e.x1",
		"Format=app bundle with Mach-O thin (arm64)\n":                                  "",
		"Format=Mach-O thin (arm64)\n":                                                  "",
		"":                                                                              "",
	} {
		if got := strings.Join(universalArchs(out), " "); got != want {
			t.Errorf("%q: %q", out, got)
		}
	}
}
