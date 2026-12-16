package notify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A popup names the bait by its kind and its file's own
// name, never where it is; the alert handed to the popup holds no bait
// path either (alerts.ForUser).
func TestPopupOmitsBaitPath(t *testing.T) {
	for _, p := range []string{
		`C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`,
		`/Users/bob/Library/Application Support/Exodus/exodus.wallet/seed.seco`,
		`/home/bob/.config/Exodus/exodus.wallet/seed.seco`,
	} {
		a := &alerts.Alert{ID: "x", Kind: alerts.KindRead, Tier: config.TierCritical, Title: "Possible stealer", Summary: "It opened your bait",
			Process: &alerts.Process{PID: 7, Image: `C:\t\x.exe`},
			Baits:   []alerts.BaitHit{{ID: "exodus", Name: "Exodus wallet", Path: p, Access: "read"}},
			Share:   nil}
		texts := map[string]string{"popup": Details(a)}
		a.Share = &alerts.Share{}
		_, texts["share popup"] = sharePopup(a, "en")
		for what, txt := range texts {
			if strings.Contains(txt, "exodus.wallet") {
				t.Errorf("%s names the bait's place: %s", what, txt)
			}
			if !strings.Contains(txt, "seed.seco") || !strings.Contains(txt, "Exodus wallet") {
				t.Errorf("%s doesn't name the bait: %s", what, txt)
			}
		}
		if u := alerts.ForUser(a); u.Baits[0].Path != "seed.seco" || a.Baits[0].Path != p {
			t.Errorf("ForUser: %q (the alert itself: %q)", u.Baits[0].Path, a.Baits[0].Path)
		}
	}
}
