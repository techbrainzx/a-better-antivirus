package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// The kernel's record of program starts stopped by something other than
// ABA: a warning that says ABA can't confirm which program started which
// until it runs, and whether ABA started it again.
func TestProcessRecordStopIsAWarning(t *testing.T) {
	for _, back := range []bool{true, false} {
		e, f := blindSetup("balanced")
		done := "ABA started it again"
		if !back {
			done = "ABA couldn't start it again (Windows refused it): it keeps trying"
		}
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpBlind, Blind: &detect.Blind{Kind: ProcessRecordKind, Key: "processrecord-stop",
			Target: "the system's record of program starts", What: "stopped the system's record of program starts", Done: done}})
		a := only(f)
		if a == nil || a.Tier != config.TierWarn || a.Title != "Something stopped the system's record of program starts" || len(f.suspended) > 0 {
			t.Fatalf("alert %+v", a)
		}
		r := strings.Join(a.Verdict.Reasons, "|")
		if !strings.Contains(r, done) || !strings.Contains(r, "can't confirm which program started which") {
			t.Fatalf("reasons %v", a.Verdict.Reasons)
		}
	}
}

// Stopped again and again: one alert, critical once it was stopped again
// within the hour.
func TestProcessRecordStoppedAgainIsCritical(t *testing.T) {
	e, f := blindSetup("balanced")
	stop := func(n int, strong bool) {
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpBlind, Blind: &detect.Blind{Kind: ProcessRecordKind,
			Key: fmt.Sprintf("processrecord-stop-%d", n), Strong: strong, What: "stopped the system's record of program starts",
			Done: "ABA started it again"}})
	}
	stop(1, false)
	stop(2, true)
	if len(f.saved) != 1 {
		t.Fatalf("%d alerts", len(f.saved))
	}
	if a := only(f); a.Tier != config.TierCritical || !strings.Contains(a.Summary, "again") {
		t.Fatalf("tier %s summary %q", a.Tier, a.Summary)
	}
}
