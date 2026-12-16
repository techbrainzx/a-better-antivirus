package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeName is a developer name anyone can put on a certificate they make
// themselves.
const fakeName = "Developer ID Application: Example Security Inc (ABCDE12345)"

// selfSigned is a copy of a harmless program signed with a certificate made
// here, named fakeName, from a keychain made here (under a HOME of the
// test's own: the login keychain and its search list are never touched),
// deleted at the end.
//
// Only with ABA_KEYCHAIN_TESTS=1, on a test Mac: making and unlocking a
// keychain is what stealers do, and ABA running on the Mac takes it for one.
func selfSigned(t *testing.T) string {
	t.Helper()
	if os.Getenv("ABA_KEYCHAIN_TESTS") != "1" {
		t.Skip("makes a keychain (ABA_KEYCHAIN_TESTS=1, on a test Mac only: ABA running here takes it for a stealer)")
	}
	for _, tool := range []string{"/usr/bin/openssl", "/usr/bin/security", "/usr/bin/codesign"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	os.MkdirAll(filepath.Join(dir, "Library/Keychains"), 0o700)
	os.MkdirAll(filepath.Join(dir, "Library/Preferences"), 0o700)
	kc := filepath.Join(dir, "test.keychain")
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("%s %v: %v %s", name, args, err, out)
		}
	}
	run("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "2",
		"-subj", "/CN="+fakeName+"/OU=ABCDE12345", "-addext", "extendedKeyUsage=codeSigning", "-addext", "keyUsage=critical,digitalSignature")
	run("/usr/bin/openssl", "pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "id.p12", "-passout", "pass:x")
	run("/usr/bin/security", "create-keychain", "-p", "x", kc)
	t.Cleanup(func() { exec.Command("/usr/bin/security", "delete-keychain", kc).Run() })
	run("/usr/bin/security", "unlock-keychain", "-p", "x", kc)
	run("/usr/bin/security", "import", "id.p12", "-k", kc, "-P", "x", "-A")
	exec.Command("/usr/bin/security", "set-key-partition-list", "-S", "apple-tool:,apple:", "-s", "-k", "x", kc).Run()
	prog := filepath.Join(dir, "prog")
	if err := os.WriteFile(prog, mustRead(t, "/usr/bin/true"), 0o755); err != nil {
		t.Fatal(err)
	}
	run("/usr/bin/codesign", "-f", "-s", fakeName, "--keychain", kc, prog)
	out, _ := exec.Command("/usr/bin/codesign", "-dv", "--verbose=2", prog).CombinedOutput()
	if !strings.Contains(string(out), "Authority="+fakeName) {
		t.Skipf("couldn't sign with the self-made certificate: %s", out)
	}
	return prog
}

// A certificate anyone can make, named like a Developer ID: not vouched
// for, and its name is shown as nobody's.
func TestSelfMadeDeveloperIDIsNobody(t *testing.T) {
	prog := selfSigned(t)
	for what, r := range map[string]Result{"check": checkOnly(prog), "Verify": Verify(prog)} {
		if r.Valid || r.Signer != "" || r.ID != "" || strings.Contains(r.String(), "Example Security") {
			t.Errorf("%s: a self-made certificate counted for its name: %+v (%s)", what, r, r)
		}
	}
	if r := VerifyBundle(prog); r.Valid || r.Signer != "" {
		t.Errorf("VerifyBundle: %+v", r)
	}
}

// Real signatures still count as before: Apple's own tools (the system's,
// the Command Line Tools', Xcode's), App Store apps (Apple's
// own App Store apps), Developer ID apps. The ones not on this Mac are
// skipped; Apple's own system tools are always there.
func TestRealSignaturesStillCount(t *testing.T) {
	cases := []struct {
		path, signer string
		must         bool
	}{
		{"/usr/bin/true", AppleSigner, true},
		{"/usr/bin/git", AppleSigner, true},
		{"/System/Applications/Calculator.app/Contents/MacOS/Calculator", AppleSigner, true},
		{"/Library/Developer/CommandLineTools/usr/bin/clang", AppleSigner, false},
		{"/Applications/Xcode.app/Contents/Developer/usr/bin/git", AppleSigner, false},
		{"/Applications/Keynote.app/Contents/MacOS/Keynote", "Mac App Store app", false},
		{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "Google LLC", false},
		{"/Applications/Firefox.app/Contents/MacOS/firefox", "Mozilla Corporation", false},
		{"/Applications/Discord.app/Contents/MacOS/Discord", "Discord, Inc.", false},
	}
	for _, c := range cases {
		if _, err := os.Stat(c.path); err != nil {
			if c.must {
				t.Errorf("%s: %v", c.path, err)
			}
			continue
		}
		if r := checkOnly(c.path); !r.Valid || !strings.HasPrefix(r.Signer, c.signer) {
			t.Errorf("%s: %+v, want valid, signed by %s", c.path, r, c.signer)
		}
	}
}

func TestRequirementFor(t *testing.T) {
	for leaf, want := range map[string]string{
		"Software Signing":                 reqApple,
		"macOS Software Signing":           reqApple,
		"Apple Mac OS Application Signing": reqAppStore,
		"Developer ID Application: X (T)":  reqDeveloperID,
		"Apple Development: x@y (T)":       reqAppleIssued,
		"Some CA":                          reqAppleIssued,
	} {
		if got := requirementFor(codesignInfo{authority: []string{leaf}}); got != want {
			t.Errorf("%s: %s", leaf, got)
		}
	}
	if r := judgeSignature(codesignInfo{authority: []string{fakeName, "Fake CA"}, identifier: "x"}, false, notAppleIssued); r.Valid || r.Signer != "" || r.ID != "" {
		t.Errorf("%+v", r)
	}
}
