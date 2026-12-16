package provenance

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	codeA = "aaaa000011112222333344445555666677778888"
	codeB = "0123456789abcdef0123456789abcdef01234567"
)

func devID(cdhash, team, id string) Result {
	return Result{Signed: true, Valid: true, Signer: "Maker Inc (" + team + ")", ID: id, cdhashes: cdhash, team: team}
}

func fileIs(r Result, calls *int) func() Result {
	return func() Result { *calls++; return r }
}

func valid(team, id, cdhash string) Code {
	return Code{Known: true, CDHash: cdhash, Flags: csValid, TeamID: team, SigningID: id}
}

func TestForRunningTheFileIsTheCode(t *testing.T) {
	n := 0
	r := ForRunning("/Applications/X.app/Contents/MacOS/X", valid("TEAM1", "com.maker.x", codeA), time.Time{}, fileIs(devID(codeA, "TEAM1", "com.maker.x"), &n))
	if !r.Valid || r.Signer != "Maker Inc (TEAM1)" {
		t.Fatalf("%+v", r)
	}
}

// Another developer's signed file at the name of a program running other
// code: never that developer's signature.
func TestForRunningSwappedFileIsNotVouched(t *testing.T) {
	n := 0
	r := ForRunning("/Users/x/Applications/Y.app/Contents/MacOS/Y", valid("EVILTEAM", "evil", codeB), time.Time{},
		fileIs(devID(codeA, "TEAM1", "com.maker.x"), &n))
	if r.Valid || r.Signer != "" || !r.IsReplaced() {
		t.Fatalf("the file at its name vouched for other code: %+v", r)
	}
	// Same team claimed, another program: still not.
	r = ForRunning("/p", valid("TEAM1", "com.maker.other", codeB), time.Time{}, fileIs(devID(codeA, "TEAM1", "com.maker.x"), &n))
	if r.Valid {
		t.Fatalf("another program of the team: %+v", r)
	}
}

// A program updated while it runs (Sparkle, an app's own updater: the new
// version at its name): the same program by the same developer, so the
// still-running old copy keeps its developer's name.
func TestForRunningUpdatedKeepsItsSigner(t *testing.T) {
	n := 0
	r := ForRunning("/Applications/X.app/Contents/MacOS/X", valid("TEAM1", "com.maker.x", codeB), time.Time{},
		fileIs(devID(codeA, "TEAM1", "com.maker.x"), &n))
	if !r.Valid || r.Signer != "Maker Inc (TEAM1)" {
		t.Fatalf("an updated app lost its signer: %+v", r)
	}
}

// The running code's own signature, checked while it was still at its
// name, counts by its fingerprint whatever is at that name now.
func TestForRunningOwnSignatureByFingerprint(t *testing.T) {
	keepCode(devID(codeB+" "+"ffff", "TEAM9", "com.maker.y"), "/old/path", "k")
	defer func() { codesMu.Lock(); delete(codes, codeB); delete(codes, "ffff"); codesMu.Unlock() }()
	n := 0
	r := ForRunning("/p", valid("TEAM9", "com.maker.y", codeB), time.Time{}, fileIs(Result{Error: "ad-hoc signature (no developer)"}, &n))
	if !r.Valid || r.Signer != "Maker Inc (TEAM9)" {
		t.Fatalf("%+v", r)
	}
}

// What the kernel says first: no file look for code it already judged.
func TestForRunningKernelAnswers(t *testing.T) {
	n := 0
	f := fileIs(devID(codeA, "TEAM1", "com.maker.x"), &n)
	if r := ForRunning("/p", Code{Known: true, Flags: csValid | csAdhoc}, time.Time{}, f); r.Valid || r.Error == "" {
		t.Fatalf("ad hoc: %+v", r)
	}
	if r := ForRunning("/p", Code{Known: true, Flags: 0, CDHash: codeA}, time.Time{}, f); r.Valid {
		t.Fatalf("invalid: %+v", r)
	}
	if r := ForRunning("/bin/ls", Code{Known: true, Flags: csValid | csPlatformBinary, SigningID: "com.apple.ls"}, time.Time{}, f); r.Signer != AppleSigner || !r.Valid {
		t.Fatalf("platform: %+v", r)
	}
	if n != 0 {
		t.Fatalf("the file was looked at %d times", n)
	}
	// Not checked in time stays that (not a pass, not Replaced).
	if r := ForRunning("/p", valid("TEAM1", "com.maker.x", codeB), time.Time{}, fileIs(Result{Unknown: true, Unchecked: UncheckedSlow}, &n)); r.Unchecked != UncheckedSlow {
		t.Fatalf("slow: %+v", r)
	}
}

// The kernel can't say (the program exited): the file at its name, unless
// it changed after the program started.
func TestForRunningUnknownCode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	n := 0
	f := fileIs(devID(codeA, "TEAM1", "com.maker.x"), &n)
	if r := ForRunning(p, Code{}, time.Now().Add(time.Hour), f); !r.Valid {
		t.Fatalf("unchanged since it started: %+v", r)
	}
	if r := ForRunning(p, Code{}, time.Now().Add(-time.Hour), f); !r.IsReplaced() {
		t.Fatalf("changed after it started: %+v", r)
	}
	if r := ForRunning(p, Code{}, time.Time{}, f); !r.Valid {
		t.Fatalf("start not known: %+v", r)
	}
}

func TestCodesignFingerprints(t *testing.T) {
	ci := parseCodesign(`Executable=/bin/ls
Identifier=com.apple.ls
CandidateCDHash sha256=AAAA000011112222333344445555666677778888
CandidateCDHashFull sha256=b113e00f18eaeacbb4b77f1914e52f3ffdd07c0bb317b1514a150770bce81533
CDHash=aaaa000011112222333344445555666677778888
Authority=Developer ID Application: Maker Inc (TEAM1)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=TEAM1
`)
	r := judgeSignature(ci, true, "")
	if r.cdhashes != codeA || r.team != "TEAM1" || !r.Valid {
		t.Fatalf("%+v %+v", ci, r)
	}
}

// Apple's own code the kernel reports is only kept for a file where only
// root can have put it: a file at that name in your folders can be another.
func TestNoteKeepsAppleOnlyWhereOnlyRootWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ls")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	Note(p, csValid, true)
	cacheMu.Lock()
	_, hit := cache[p]
	cacheMu.Unlock()
	if hit {
		t.Fatal("Apple's kept for a file in a folder anyone can change")
	}
	Note(p, csValid|csAdhoc, false)
	cacheMu.Lock()
	c, hit := cache[p]
	cacheMu.Unlock()
	if !hit || c.r.Valid {
		t.Fatalf("ad hoc not kept: %+v", c)
	}
}

// Ad-hoc code the linker signed (what a program built on a Mac gets): the
// kernel gives it no ad-hoc flag; the file says what it is, not Replaced.
func TestForRunningLinkerSignedIsAdHoc(t *testing.T) {
	n := 0
	r := ForRunning("/p", Code{Known: true, CDHash: codeA, Flags: 0x22020201, SigningID: "a.out"}, time.Time{},
		fileIs(Result{Error: "ad-hoc signature (no developer)"}, &n))
	if r.Valid || r.IsReplaced() || r.Error != "ad-hoc signature (no developer)" {
		t.Fatalf("%+v", r)
	}
}

// A file swapped in at a name (renamed over it) never shares the earlier
// file's key, so it can't inherit its check; nor can a file changed in
// place.
func TestFileKeyAfterSwap(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "prog"), filepath.Join(dir, "other")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("same size"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	when := time.Now().Add(-time.Hour)
	os.Chtimes(a, when, when)
	os.Chtimes(b, when, when)
	before, _ := fileKey(a)
	if err := os.Rename(b, a); err != nil {
		t.Fatal(err)
	}
	after, _ := fileKey(a)
	if before == after {
		t.Fatal("a swapped-in file has the key of the one before")
	}
	if err := os.WriteFile(a, []byte("same size"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(a, when, when)
	if again, _ := fileKey(a); again == after {
		t.Fatal("a file rewritten in place kept its key")
	}
}
