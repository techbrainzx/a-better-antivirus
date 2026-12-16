package classify

import (
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// scannerPlace is a scanner installed for everyone on this system, the
// maker its signature names, the rule's form of that maker, one that
// only has the same words in its name, and another install place.
func scannerPlace(t *testing.T) (image, signer, want, lookalike, elsewhere string) {
	switch runtime.GOOS {
	case "darwin":
		return "/Applications/Scan.app/Contents/MacOS/scan", "Example Scan Ltd (ABCDE12345)", "(ABCDE12345)",
			"Example Scan Ltd (ZZZZZ99999)", "/Applications/Other.app/Contents/MacOS/scan"
	case "windows":
		return `C:\Program Files\Scan\scan.exe`, "Example Scan Ltd", "Example Scan Ltd",
			"Example Scan Ltd Tools", `C:\Program Files\Other\scan.exe`
	}
	// (Linux: a package's program outside the system's tool folders.)
	return "/opt/scan/bin/scan", "scan", "scan", "scan-extra", "/opt/other/bin/scan"
}

// A scanner's rule never covers anything outside a scan's reads: not the
// sweep and wreck checks (a write, a delete), not tricks, not traps.
func TestScannerRuleIsOnlyForScans(t *testing.T) {
	image, signer, want, _, _ := scannerPlace(t)
	sig := provenance.Result{Signed: true, Valid: true, Signer: signer}
	c := &Classifier{Env: DefaultEnv(), Ignore: []config.IgnoreRule{{Path: image, Signer: want, Scanner: true, Tricks: true}},
		Ancestors: func(uint32) []procinfo.Ancestor { return nil }}
	if c.SweepExempt(image, 1, &sig) {
		t.Fatal("exempt from the sweep and wreck checks outside a scan")
	}
	if c.TricksAllowed(image, 1, "documents-passwords", &sig) {
		t.Fatal("tricks allowed")
	}
	if _, ok := c.TrapRule("hidden-desktop", image, 1, sig); ok {
		t.Fatal("covered for a trap")
	}
}

func TestScannerSignerIsExact(t *testing.T) {
	for _, tc := range []struct {
		signer, want string
		ok           bool
	}{
		{"Example Scan Ltd (ABCDE12345)", "(ABCDE12345)", true},
		{"Other Ltd (ABCDE12345)", "(ABCDE12345)", true}, // (the team is the maker: Apple issues it)
		{"Example Scan Ltd (ZZZZZ99999)", "(ABCDE12345)", false},
		{"Example Scan Ltd", "Example Scan Ltd", true},
		{"example scan ltd", "Example Scan Ltd", true},
		{"Example Scan Ltd Tools", "Example Scan Ltd", false},
		{"Example Scan", "Example Scan Ltd", false},
		{"", "Example Scan Ltd", false},
	} {
		if got := ScannerSigner(tc.signer, tc.want); got != tc.ok {
			t.Errorf("ScannerSigner(%q, %q) = %v", tc.signer, tc.want, got)
		}
	}
	if TeamOf("Example Scan Ltd (ABCDE12345)") != "(ABCDE12345)" || TeamOf("Example Scan Ltd") != "" || TeamOf("x(ABCDE12345)") != "" {
		t.Error("TeamOf")
	}
}
