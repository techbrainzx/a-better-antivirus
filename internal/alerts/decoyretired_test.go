package alerts

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestADecoyRetiredNoticeWaitsForNothing(t *testing.T) {
	st := config.NewState()
	for _, a := range []*Alert{
		{ID: "a1", Kind: KindDecoyRetired, Tier: config.TierWarn, Status: "open",
			Process: &Process{PID: 20000, Image: "/Applications/Discord.app/Contents/MacOS/Discord"},
			Verdict: classify.Verdict{Tier: config.TierWarn, DecoyOwner: true}},
		{ID: "a2", Kind: KindDecoyRetired, Tier: config.TierWarn, Status: "open"}, // (the service's own notice)
	} {
		if got := Answers(a, st); len(got) != 0 {
			t.Errorf("%s waits for %v", a.ID, got)
		}
		if a.Tier == config.TierCritical {
			t.Errorf("%s is critical", a.ID)
		}
		if _, waiting, _ := CountsOf([]*Alert{a}, st); waiting != 0 {
			t.Errorf("%s counted as waiting", a.ID)
		}
	}
}
