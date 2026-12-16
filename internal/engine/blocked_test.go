package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A program on the blocklist ("Not mine") is frozen whatever the
// protection level says; one that must never be frozen is only told about.
func TestBlockedIsAlwaysFrozen(t *testing.T) {
	blocked := classify.Verdict{Tier: config.TierCritical, Blocked: true}
	for _, acts := range [][]config.Action{nil, {config.ActionBlockProgram}, {config.ActionFreeze, config.ActionIsolate}} {
		got := keepGoing(acts, blocked)
		if !config.Has(got, config.ActionFreeze) {
			t.Errorf("%v: not frozen (%v)", acts, got)
		}
		for _, a := range acts {
			if !config.Has(got, a) {
				t.Errorf("%v: lost %s", acts, a)
			}
		}
	}
	watch := classify.Verdict{Tier: config.TierCritical, Blocked: true, NoStop: true}
	if got := keepGoing([]config.Action{config.ActionFreeze, config.ActionKill}, watch); len(got) != 0 {
		t.Errorf("a watched program would be stopped: %v", got)
	}
	if got := keepGoing(nil, classify.Verdict{Tier: config.TierCritical}); len(got) != 0 {
		t.Errorf("Alert only froze an ordinary verdict: %v", got)
	}
}
