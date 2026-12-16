package cli

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// E14: removal checks the bait tokens at that moment against the set the
// review showed: added, replaced (same count) or removed tokens need a new
// review; a deliberate skip is its own decision.
func TestRemovalIsBoundToTheReviewedTokens(t *testing.T) {
	old := loadBeaconTokens
	oldDetails := jsonDetails
	t.Cleanup(func() { loadBeaconTokens, jsonDetails = old, oldDetails })
	a := config.BeaconToken{Kind: "web", Token: "a", ManageURL: "https://canarytokens.org/nest/manage/a"}
	b := config.BeaconToken{Kind: "web", Token: "b", ManageURL: "https://canarytokens.org/nest/manage/b"}
	c := config.BeaconToken{Kind: "aws_keys", Token: "c", ManageURL: "https://canarytokens.org/nest/manage/c"}
	reviewed := config.BeaconRevision([]config.BeaconToken{a, b})
	now := []config.BeaconToken{a, b}
	loadBeaconTokens = func() ([]config.BeaconToken, error) { return now, nil }

	if err := beaconReviewHolds(reviewed, false); err != nil {
		t.Fatalf("unchanged: %v", err)
	}
	for name, set := range map[string][]config.BeaconToken{"added": {a, b, c}, "replaced": {a, c}, "removed": {a}} {
		now = set
		if err := beaconReviewHolds(reviewed, false); err == nil {
			t.Errorf("%s: removal went ahead on the old review", name)
		}
	}
	now = []config.BeaconToken{a, c}
	if err := beaconReviewHolds("", false); err == nil {
		t.Error("no review, tokens there: went ahead")
	}
	if err := beaconReviewHolds("", true); err != nil {
		t.Errorf("a deliberate skip: %v", err)
	}
	now = nil
	if err := beaconReviewHolds("", false); err != nil {
		t.Errorf("no tokens: %v", err)
	}
}
