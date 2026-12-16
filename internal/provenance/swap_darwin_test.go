package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// swapDirs exchanges two folders in one step (what a program racing ABA's
// looks does: the file itself is never touched).
func swapDirs(t *testing.T, a, b string) {
	t.Helper()
	if err := unix.RenamexNp(a, b, unix.RENAME_SWAP); err != nil {
		t.Fatal(err)
	}
}

// twoFolders makes dir/app holding prog (a copy of what) and dir/other
// holding prog (a copy of other, re-signed ad hoc when adhoc).
func twoFolders(t *testing.T, what, other string, adhoc bool) (prog, app, alt string) {
	t.Helper()
	dir := t.TempDir()
	app, alt = filepath.Join(dir, "app"), filepath.Join(dir, "other")
	for _, d := range []struct{ dir, from string }{{app, what}, {alt, other}} {
		if err := os.Mkdir(d.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(d.from)
		if err != nil {
			t.Skip(err)
		}
		if err := os.WriteFile(filepath.Join(d.dir, "prog"), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if adhoc {
		if out, err := exec.Command("/usr/bin/codesign", "-s", "-", "-f", filepath.Join(alt, "prog")).CombinedOutput(); err != nil {
			t.Fatalf("ad hoc: %v %s", err, out)
		}
	}
	return filepath.Join(app, "prog"), app, alt
}

// A folder on the way swapped for another one while ABA looks, and back:
// whatever codesign saw, the answer is never kept for the file at the name
// (or given to it) unless it is that file.
func TestFolderSwappedDuringTheLooksLendsNothing(t *testing.T) {
	t.Cleanup(func() { afterOpen, betweenLooks = nil, nil })

	// The file ABA opened is an ad-hoc program; codesign is shown Apple's
	// own tool in its place for both looks.
	prog, app, alt := twoFolders(t, "/usr/bin/true", "/usr/bin/true", true)
	swapDirs(t, app, alt) // (prog: the ad-hoc one)
	swaps := 0
	afterOpen = func(string) { swapDirs(t, app, alt); swaps++ }
	r, key := check(prog)
	afterOpen = nil
	if swaps%2 == 1 {
		swapDirs(t, app, alt) // (back: the ad-hoc one at the name again)
	}
	if r.Valid || r.Signer == AppleSigner || key != "" {
		t.Fatalf("an ad-hoc program got the answer for what was swapped in: %+v key=%q", r, key)
	}
	if !r.Unknown || r.Unchecked != UncheckedChanged || r.NotItsDoing() {
		t.Fatalf("swapped on every look: not Unknown for its change: %+v", r)
	}
	if v := Verify(prog); v.Valid {
		t.Fatalf("Verify after the race: %+v", v)
	}

	// Swapped between the two looks: the check is pinned to the first
	// look's code and certificate (another of Apple's tools has another).
	prog, app, alt = twoFolders(t, "/usr/bin/true", "/usr/bin/false", false)
	swaps = 0
	betweenLooks = func(string) { swapDirs(t, app, alt); swaps++ }
	r, key = check(prog)
	betweenLooks = nil
	if swaps%2 == 1 {
		swapDirs(t, app, alt)
	}
	if r.Valid || key != "" {
		t.Fatalf("swapped between the looks, still vouched for: %+v key=%q", r, key)
	}
	if !strings.Contains(r.Error, "changed while it was checked") {
		t.Fatalf("the wrong reason: %q", r.Error)
	}

	// Nothing swapped: the same check is vouched for, for that file.
	if r, key := check(prog); !r.Valid || r.Signer != AppleSigner || key == "" {
		t.Fatalf("an untouched copy of Apple's tool: %+v key=%q", r, key)
	}
}

// The check names the certificate the first look read, exactly: a real
// file checked against another certificate's hash fails.
func TestCheckPinsTheCertificate(t *testing.T) {
	dir := t.TempDir()
	ci := readSignature(t.Context(), "/usr/bin/true", dir)
	req, ok := pinned(ci)
	if !ok || !strings.Contains(req, `certificate leaf = H"`+ci.leaf+`"`) || !strings.Contains(req, `cdhash H"`+ci.cdhash+`"`) {
		t.Fatalf("not pinned: %q ok=%v", req, ok)
	}
	if ok, msg := verifyCode("/usr/bin/true", req, ci.arch); !ok {
		t.Fatalf("Apple's tool fails its own pin: %s", msg)
	}
	ci.leaf = strings.Repeat("0", 40)
	req, _ = pinned(ci)
	if ok, _ := verifyCode("/usr/bin/true", req, ci.arch); ok {
		t.Fatal("another certificate's hash passed")
	}
	if _, ok := pinned(codesignInfo{cdhash: ci.cdhash}); ok {
		t.Fatal("pinned without a certificate")
	}
}

// A change during one check only (an update copied in, once) is settled by
// looking once more: the answer is for the file then at the name, and it
// is kept for that file only.
func TestOneChangeIsLookedAtAgain(t *testing.T) {
	t.Cleanup(func() { afterOpen = nil })
	prog, app, alt := twoFolders(t, "/usr/bin/true", "/usr/bin/true", true)
	swapDirs(t, app, alt) // (prog: the ad-hoc one)
	swaps := 0
	afterOpen = func(string) {
		if swaps == 0 {
			swapDirs(t, app, alt) // (Apple's tool at the name from now on)
		}
		swaps++
	}
	r, key := check(prog)
	afterOpen = nil
	if swaps != 2 {
		t.Fatalf("looked %d times, want 2", swaps)
	}
	if !r.Valid || r.Signer != AppleSigner || key == "" || key != keyOf(t, prog) {
		t.Fatalf("the file at the name after one change: %+v key=%q", r, key)
	}
	if s := (Result{Signed: true, Unknown: true, Unchecked: UncheckedChanged, Error: "x"}).String(); !strings.Contains(s, "not checked") {
		t.Fatalf("an Unknown said as %q", s)
	}
}

func keyOf(t *testing.T, p string) string {
	t.Helper()
	k, ok := fileKey(p)
	if !ok {
		t.Fatalf("no key for %s", p)
	}
	return k
}
