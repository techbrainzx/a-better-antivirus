package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Mac look on 4h, line 3: a copy of a program you had ended read a bait
// and quit before ABA heard it start; the read was put down to Terminal
// and only noted quietly. Now said first, and told.
func TestRelaunchFirst(t *testing.T) {
	v := classify.Verdict{Tier: config.TierInfo, Reasons: []string{"typed at a terminal"}}
	relaunchFirst(&v, "y is reader4, which you ended")
	if v.Tier != config.TierWarn || len(v.Reasons) != 2 || v.Reasons[0] != "y is reader4, which you ended" {
		t.Fatalf("got %v %q", v.Tier, v.Reasons)
	}
	v = classify.Verdict{Tier: config.TierCritical, Reasons: []string{"x"}}
	relaunchFirst(&v, "w")
	if v.Tier != config.TierCritical || v.Reasons[0] != "w" {
		t.Fatalf("critical kept: got %v %q", v.Tier, v.Reasons)
	}
	v = classify.Verdict{Tier: config.TierInfo, Reasons: []string{"x"}}
	relaunchFirst(&v, "")
	if v.Tier != config.TierInfo || len(v.Reasons) != 1 {
		t.Fatalf("no relaunch: got %v %q", v.Tier, v.Reasons)
	}
}
