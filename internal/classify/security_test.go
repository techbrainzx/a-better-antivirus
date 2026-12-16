package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestSecurityVendor(t *testing.T) {
	for signer, want := range map[string]string{
		"ESET, spol. s r.o.": "ESET", "AO Kaspersky Lab": "Kaspersky", "Bitdefender SRL": "Bitdefender", "Avast Software s.r.o.": "Avast", "AO Kaspersky Lab ": "Kaspersky",
		"Gen Digital Inc.": "Gen Digital (Norton, Avast, AVG)", "Malwarebytes Inc": "Malwarebytes", "McAfee, LLC": "McAfee",
		"Sophos Ltd": "Sophos", "Trend Micro, Inc.": "Trend Micro", "CrowdStrike, Inc.": "CrowdStrike", "WithSecure Oyj": "WithSecure",
		"Microsoft Windows": "", "Microsoft Corporation": "", "Google LLC": "", "Discord Inc.": "", "": "",
		// Names that only contain one: never a security company.
		"Preset Software Ltd": "", "Reset Labs Inc.": "", "Big Data Inc.": "", "Heimdall Tools LLC": "", "Avastar Games": "",
		"Not ESET, spol. s r.o. Ltd": "", "ESET": "", "  eset,   SPOL.  s   r.o. ": "ESET",
	} {
		if got := SecurityVendor(provenance.Result{Signed: true, Valid: true, Signer: signer}); got != want {
			t.Errorf("SecurityVendor(%q) = %q, want %q", signer, got, want)
		}
	}
	if SecurityVendor(provenance.Result{Signed: true, Signer: "ESET, spol. s r.o."}) != "" {
		t.Error("a signature that doesn't check out named a vendor")
	}
}
