package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// An installer that vouches for a program in Program Files (signed, not
// Windows'): only where it's Windows' running tree or the kernel's own
// record that says it started it; never on the start reports' word.
func TestInstallerOnlyTheReportsNameVouchesForNothing(t *testing.T) {
	const setup = `C:\Program Files\Vendor\setup.exe`
	for _, reportOnly := range []bool{false, true} {
		anc := []procinfo.Ancestor{{PID: 70, Image: setup, CreateTime: 5, Exited: true, Recorded: true, Unconfirmed: reportOnly}}
		cl := &Classifier{Env: env,
			Ancestors: func(uint32) []procinfo.Ancestor { return anc },
			Verify: func(string) provenance.Result {
				return provenance.Result{Signed: true, Valid: true, Signer: "Vendor Ltd"}
			}}
		_, installer := cl.installStarter(900)
		if (installer != "") == reportOnly {
			t.Fatalf("report only %v: installer %q", reportOnly, installer)
		}
	}
}
