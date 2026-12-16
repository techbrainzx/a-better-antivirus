package trust

import (
	"errors"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// TimedRule only accepts an unanswered catch with enough evidence already
// on record. Never reread a possibly replaced file to manufacture a pin.
// Start with the regular rule, then narrow sweeps and backups to the baits
// actually observed, without a folder or version wildcard.
func TimedRule(a *alerts.Alert) (config.IgnoreRule, error) {
	var none config.IgnoreRule
	if !alerts.Trustable(a) || a.Status != "open" || a.Dispute.Active() || a.Verdict.Blocked ||
		a.Verdict.Untrusted != nil || len(a.Baits) == 0 {
		return none, errors.New("temporary trust requires an eligible open catch")
	}
	r, why := Rule(a)
	if why != "" {
		return none, errors.New(why)
	}
	r.Path, r.Folders, r.Baits = a.Process.Image, nil, nil
	for _, hit := range a.Baits {
		id := hit.ID
		if key := config.BaitAccountKey(id); id == "" || key != "" && key != r.AccountID {
			return none, errors.New("couldn't verify the scope of this catch")
		}
		if r.AccountID != "" {
			id = config.CatalogBaitID(id)
		}
		if !containsFold(r.Baits, id) {
			r.Baits = append(r.Baits, id)
		}
	}
	if !config.ValidTimedRule(r) {
		return none, errors.New("temporary trust needs a verified program or command and specific baits")
	}
	return r, nil
}
