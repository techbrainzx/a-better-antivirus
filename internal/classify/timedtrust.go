package classify

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Check temporary grants only on the direct read or trap. They never
// participate in sweep, launcher, script migration or learned-file passes.
func (c *Classifier) timedMatch(image string, pid uint32, bait string, sig *provenance.Result) (Verdict, bool) {
	return c.timedVerdict(image, pid, bait, sig, config.TimedTrust.Active)
}

func (c *Classifier) timedVerdict(image string, pid uint32, bait string, sig *provenance.Result, active func(config.TimedTrust) bool) (Verdict, bool) {
	for _, grant := range c.TimedTrust {
		r := grant.Rule
		signer := ""
		if r.Signer != "" {
			if sig == nil || !sig.Valid || !strings.EqualFold(sig.Signer, r.Signer) {
				continue
			}
			signer = sig.Signer
		}
		if c.ruleMatches(r, image, pid, bait, signer, sig != nil) && active(grant) {
			return Verdict{Tier: config.TierInfo, Ignored: true, ByRule: true, Temporary: true, Reasons: []string{"matches your temporary trust rule " + grant.Description()}}, true
		}
	}
	return Verdict{}, false
}
