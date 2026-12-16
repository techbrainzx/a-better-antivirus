package trust

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountRulesStaySeparate(t *testing.T) {
	image := filepath.Join(t.TempDir(), "reader.exe")
	makeAlert := func(sid, bait string) *alerts.Alert {
		return &alerts.Alert{ID: sid, Kind: alerts.KindRead, Process: &alerts.Process{Image: image, SHA256: strings.Repeat("ab", 32)}, Baits: []alerts.BaitHit{{Account: "Same name", AccountID: config.AccountID(sid), ID: bait}}}
	}
	a, b := makeAlert("primary", config.RealDataBait), makeAlert("second", config.RealDataBait)
	r, why := Rule(a)
	if why != "" || r.AccountID != config.AccountID("primary") {
		t.Fatalf("scope: %+v %s", r, why)
	}
	other, why := Rule(b)
	if why != "" || other.ID() == r.ID() || other.SameProgram(r) || Covered(r, []config.IgnoreRule{other}) {
		t.Fatalf("merged: %+v %s", other, why)
	}
	if got := Suggest([]*alerts.Alert{a, b}, nil); len(got) != 2 {
		t.Fatalf("merged suggestions %+v", got)
	}
	b.Baits[0].ID = config.AccountBaitID("second", "discord")
	other, why = Rule(b)
	if why != "" || len(other.Baits) != 1 || other.Baits[0] != "discord" || !other.CoversBait(b.Baits[0].ID) {
		t.Fatalf("scoped bait %+v %s", other, why)
	}
	a.Baits = append(a.Baits, b.Baits[0])
	if ForGood(a) {
		t.Fatal("mixed owners made a permanent rule")
	}
}
