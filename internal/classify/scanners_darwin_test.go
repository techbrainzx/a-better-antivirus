package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// An antivirus scanner is never reported, but only when it's signed by the
// vendor its name belongs to. Anyone can call a program clamscan or ESET
// and sign it with their own Developer ID: that's an ordinary program.
func TestScannerNameNeedsItsVendorsTeam(t *testing.T) {
	const (
		eset   = "/Applications/ESET Endpoint Security.app/Contents/MacOS/esets_daemon"
		posing = "/Applications/Cleaner.app/Contents/MacOS/esets_daemon"
		clam   = "/usr/local/bin/clamscan"
	)
	for _, tc := range []struct {
		name, image, signer string
		ignored             bool
	}{
		{"ESET's own daemon", eset, "ESET, spol. s r.o. (P8DQRXPVLP)", true},
		{"ESET's name, another developer's signature", posing, "Cleaner Labs LLC (ZZZZZ99999)", false},
		{"ESET's name, a made-up team in the vendor's name", posing, "ESET, spol. s r.o. (ZZZZZ99999)", false},
		{"clamscan signed by some developer", clam, "Cleaner Labs LLC (ZZZZZ99999)", false},
		{"ClamAV's installer team (third-party page)", "/usr/local/clamav/bin/clamscan", "Cisco Systems, Inc. (DE8Y96K9QP)", true},
		{"clamd, a made-up team", "/usr/local/clamav/sbin/clamd", "Cisco Systems, Inc. (ZZZZZ99999)", false},
		{"McAfee's scanner, McAfee's team (third-party page)", "/Library/McAfee/agent/bin/VShieldScanner", "McAfee, LLC (GT8P3H7SPW)", true},
		{"Webroot's daemon, Webroot's team (third-party page)", "/Applications/Webroot SecureAnywhere.app/Contents/MacOS/wsdaemon", "Webroot Inc. (6Q6RVXVYC2)", true},
		{"McAfee's name, another developer", "/Applications/Cleaner.app/Contents/MacOS/VShieldScanner", "Cleaner Labs LLC (ZZZZZ99999)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			procs[80] = proc{parent: 1, image: tc.image, args: []string{tc.image}}
			world(t, procs)
			base := view.Verify
			view.Verify = func(p string) provenance.Result {
				if p == tc.image {
					return provenance.Result{Signed: true, Valid: true, Signer: tc.signer}
				}
				return base(p)
			}
			c := &Classifier{}
			v := c.Final(tc.image, 80, Bait{ID: "x", Secret: SecretFiles, Path: desktopTxt}, view.Verify(tc.image))
			said := strings.Join(v.Reasons, " | ")
			if v.Ignored != tc.ignored || strings.Contains(said, "antivirus scanner") != tc.ignored {
				t.Fatalf("ignored %v, want %v: %q", v.Ignored, tc.ignored, v.Reasons)
			}
		})
	}
}
