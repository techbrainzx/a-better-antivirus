package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDarwinApple(t *testing.T) {
	for _, p := range []string{"/bin/ls", "/usr/bin/osascript", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"} {
		r := Verify(p)
		if !r.Valid || r.Signer != AppleSigner {
			t.Errorf("%s: %+v", p, r)
		}
	}
}

func TestDarwinUnsigned(t *testing.T) {
	dir := t.TempDir()
	// A copy of an Apple program, changed throughout: its signature no
	// longer matches.
	b, err := os.ReadFile("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	for i := 4096; i < len(b)-4096; i += 4096 {
		b[i] ^= 0xff
	}
	tampered := filepath.Join(dir, "echo")
	os.WriteFile(tampered, b, 0o755)
	if r := Verify(tampered); r.Valid {
		t.Errorf("tampered copy: %+v", r)
	}
	// What a program built on a Mac gets: an ad-hoc signature.
	adhoc := filepath.Join(dir, "adhoc")
	os.WriteFile(adhoc, mustRead(t, "/bin/echo"), 0o755)
	if out, err := exec.Command("/usr/bin/codesign", "--force", "-s", "-", adhoc).CombinedOutput(); err != nil {
		t.Skipf("codesign: %v %s", err, out)
	}
	if r := Verify(adhoc); r.Valid || r.Signed {
		t.Errorf("ad-hoc: %+v", r)
	}
	// Plain data isn't code at all.
	txt := filepath.Join(dir, "notes.txt")
	os.WriteFile(txt, []byte("hello"), 0o644)
	if r := Verify(txt); r.Valid || r.Signed {
		t.Errorf("text file: %+v", r)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDarwinJudgeSignature(t *testing.T) {
	devID := codesignInfo{authority: []string{"Developer ID Application: Google LLC (EQHXZ8M8AV)", "Developer ID Certification Authority", "Apple Root CA"}, teamID: "EQHXZ8M8AV"}
	if r := judgeSignature(devID, true, ""); !r.Valid || r.Signer != "Google LLC (EQHXZ8M8AV)" {
		t.Errorf("Developer ID: %+v", r)
	}
	if r := judgeSignature(devID, false, "a sealed resource is missing or invalid"); r.Valid || !r.Signed {
		t.Errorf("Developer ID that doesn't verify: %+v", r)
	}
	dev := codesignInfo{authority: []string{"Apple Development: someone (ABCDE12345)", "Apple Worldwide Developer Relations Certification Authority", "Apple Root CA"}}
	if r := judgeSignature(dev, true, ""); r.Valid {
		t.Errorf("development signature: %+v", r)
	}
	// Someone's own certificate authority calling itself Apple's.
	fake := codesignInfo{authority: []string{"Software Signing", "My CA"}}
	if r := judgeSignature(fake, true, ""); r.Valid {
		t.Errorf("fake chain: %+v", r)
	}
	out := "Executable=/tmp/x\nIdentifier=x-55554944\nFormat=Mach-O thin (arm64)\nSignature=adhoc\nTeamIdentifier=not set\n"
	if ci := parseCodesign(out); !ci.adhoc || ci.teamID != "" {
		t.Errorf("parse: %+v", ci)
	}
}

// An app whose nested framework folder carries Finder information (what
// Google Chrome's own disk image leaves on it) is still vouched for by its
// signature; a file changed inside it still isn't.
func TestDarwinFinderInfoIsNotCode(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "T.app")
	fw := filepath.Join(app, "Contents/Frameworks/F.framework")
	exe := filepath.Join(app, "Contents/MacOS/T")
	for _, d := range []string{filepath.Dir(exe), filepath.Join(app, "Contents/Resources"), filepath.Join(fw, "Versions/A/Resources")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plist := func(exe, id, kind string) []byte {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>` + exe +
			`</string><key>CFBundleIdentifier</key><string>` + id + `</string><key>CFBundlePackageType</key><string>` + kind + `</string></dict></plist>`)
	}
	os.WriteFile(exe, mustRead(t, "/bin/echo"), 0o755)
	os.WriteFile(filepath.Join(app, "Contents/Info.plist"), plist("T", "lab.finderinfo.t", "APPL"), 0o644)
	os.WriteFile(filepath.Join(app, "Contents/Resources/words.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(fw, "Versions/A/F"), mustRead(t, "/bin/cat"), 0o755)
	os.WriteFile(filepath.Join(fw, "Versions/A/Resources/Info.plist"), plist("F", "lab.finderinfo.f", "FMWK"), 0o644)
	os.Symlink("A", filepath.Join(fw, "Versions/Current"))
	os.Symlink("Versions/Current/F", filepath.Join(fw, "F"))
	os.Symlink("Versions/Current/Resources", filepath.Join(fw, "Resources"))
	for _, p := range []string{fw, app} {
		if out, err := exec.Command("/usr/bin/codesign", "--force", "-s", "-", p).CombinedOutput(); err != nil {
			t.Skipf("codesign: %v %s", err, out)
		}
	}
	// ("always": this is about the files matching their signature, which is
	// ad hoc here; who issued it is TestSelfMadeDeveloperIDIsNobody's.)
	if ok, msg := verifyCode(exe, "always", ""); !ok {
		t.Fatalf("freshly signed: %s", msg)
	}
	// (Finder's folder information: its place in the window, as Chrome's image has it)
	info := "00000000000000000000FFFFFFFF00000000000000000000000000000000000000"[:64]
	if out, err := exec.Command("/usr/bin/xattr", "-wx", "com.apple.FinderInfo", info, fw).CombinedOutput(); err != nil {
		t.Skipf("xattr: %v %s", err, out)
	}
	if out, err := exec.Command("/usr/bin/codesign", "--verify", "--strict", exe).CombinedOutput(); err == nil || !finderDetritus(string(out)) {
		t.Fatalf("expected codesign's strict rules to complain about Finder information: %v %s", err, out)
	}
	if ok, msg := verifyCode(exe, "always", ""); !ok {
		t.Errorf("Finder information on a folder made the signature not count: %s", msg)
	}
	// A changed file inside still fails, Finder information or not.
	os.WriteFile(filepath.Join(app, "Contents/Resources/words.txt"), []byte("changed"), 0o644)
	if ok, _ := verifyCode(exe, "always", ""); ok {
		t.Error("a changed file inside the app still counted as signed")
	}
}

func TestFinderDetritus(t *testing.T) {
	for out, want := range map[string]bool{
		"/A/T: resource fork, Finder information, or similar detritus not allowed\nIn subcomponent: /A/F.framework\n": true,
		"/A/T: resource fork, Finder information, or similar detritus not allowed":                                    true,
		"/A/T: a sealed resource is missing or invalid\nIn subcomponent: /A/F.framework":                              false,
		"/A/T: code object is not signed at all":                                                                      false,
		"":                                                                                                            false,
		"/A/T: resource fork, Finder information, or similar detritus not allowed\n/A/T: a sealed resource is missing or invalid": false,
	} {
		if got := finderDetritus(out); got != want {
			t.Errorf("%q: %v, want %v", out, got, want)
		}
	}
}
