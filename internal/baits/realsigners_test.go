package baits

import (
	"os"
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// realMacSigners are signers read off real apps on a Mac (codesign -dv,
// 2026-12-14), and the ones their makers publish. Every macOS bait rule for
// the app must take them; a lookalike name on someone else's team must not
// pass.
var realMacSigners = map[string][]string{
	"chrome-profile":  {"Google LLC (EQHXZ8M8AV)"},
	"brave":           {"Brave Software, Inc. (KL8N8XSYF4)"},
	"firefox-profile": {"Mozilla Corporation (43AQ936H96)"},
	"thunderbird":     {"Mozilla Corporation (43AQ936H96)"},
	"discord":         {"Discord, Inc. (53Q6R32WPB)"},
	"telegram":        {"TELEGRAM MESSENGER LLP (6N38VWS5BX)", "Telegram FZ-LLC (C67CF9S4VU)"},
	"obs":             {"Wizards of OBS LLC (2MMRE5MTB8)"},
	"edge-profile":    {"Microsoft Corporation (UBF8T346G9)"},
	"minecraft":       {"Microsoft Corporation (UBF8T346G9)"},
}

var lookalikeMacSigners = map[string][]string{
	"chrome-profile": {"Google LLC Tools (ZZZZZ99999)", "Evil (EQHXZ8M8AV) Ltd (ZZZZZ99999)"},
	"discord":        {"Discord, Inc. Tools (ZZZZZ99999)"},
	"telegram":       {"Telegram FZ-LLC Ltd (ZZZZZ99999)", "TELEGRAM (ZZZZZ99999)"},
	"bitwarden":      {"Bitwarden Inc Helper (ZZZZZ99999)"},
	"steam":          {"Valve Corporation Fan Club (ZZZZZ99999)"},
	"atomic":         {"ATOMIC (ZZZZZ99999)"},
}

func TestRealMacSignersPassTheBaitRules(t *testing.T) {
	b, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	defer usePlaces(inUseFile, runtime.GOOS)
	usePlaces(p, "darwin")
	rule := map[string]string{}
	for _, s := range Catalog {
		rule[s.ID] = s.Signer
	}
	for id, signers := range realMacSigners {
		want, ok := rule[id]
		if !ok || want == "" {
			t.Errorf("%s: no macOS signer rule", id)
			continue
		}
		for _, s := range signers {
			if !provenance.SignedBy(s, want) {
				t.Errorf("%s: the real app's signer %q doesn't pass %q", id, s, want)
			}
		}
	}
	for id, signers := range lookalikeMacSigners {
		for _, s := range signers {
			if provenance.SignedBy(s, rule[id]) {
				t.Errorf("%s: lookalike %q passes %q", id, s, rule[id])
			}
		}
	}
}
