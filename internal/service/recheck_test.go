package service

import (
	"errors"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A configuration reload (an answer to a catch) looks again only at the
// baits that aren't known to be fine as of a moment ago: each look opens
// the bait, and on Windows takes instant freeze off it for that moment.
func TestReloadLooksOnlyAtBaitsNotFineLately(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		bs   config.BaitState
		want bool
	}{
		{"fine a minute ago", config.BaitState{Status: "ok", LastCheck: now.Add(-time.Minute)}, false},
		{"never checked (just planted)", config.BaitState{Status: "ok"}, true},
		{"not fine at its last check", config.BaitState{Status: "error", LastCheck: now.Add(-time.Minute)}, true},
		{"checked a check ago", config.BaitState{Status: "ok", LastCheck: now.Add(-healthEvery)}, true},
		{"checked in the future (the clock was set back)", config.BaitState{Status: "ok", LastCheck: now.Add(time.Hour)}, true},
	} {
		if got := recheckBait(&c.bs, now.Add(-time.Hour), now); got != c.want {
			t.Errorf("%s: looked at again %v, want %v", c.name, got, c.want)
		}
	}
}

// Account discovery runs alongside the startup check. An upgrade can
// enroll a profile just after some of its files were already checked.
func TestRecheckAfterEnrollment(t *testing.T) {
	now := time.Now()
	enrolled := now.Add(-time.Second)
	b := &config.BaitState{Status: "ok", LastCheck: enrolled.Add(-time.Millisecond)}
	if !recheckBait(b, enrolled, now) {
		t.Fatal("reused a check from before enrollment")
	}
	b.LastCheck = enrolled
	if recheckBait(b, enrolled, now) {
		t.Fatal("reopened a file already checked for this enrollment")
	}
}

func TestRepairNeedsVerification(t *testing.T) {
	var repairs, checks int
	var problem = []baits.Problem{{Kind: "missing"}}
	repair := func() error { repairs++; return nil }
	check := func() []baits.Problem { checks++; return problem }
	if err := verifiedRepair(false, repair, check); err == nil || repairs != 0 || checks != 0 {
		t.Fatalf("missing definition: %v, repairs %d checks %d", err, repairs, checks)
	}
	failure := errors.New("write failed")
	if err := verifiedRepair(true, func() error { return failure }, check); !errors.Is(err, failure) || checks != 0 {
		t.Fatalf("failed write: %v", err)
	}
	if err := verifiedRepair(true, repair, check); err == nil || checks != 1 {
		t.Fatalf("unverified repair: %v", err)
	}
	problem = nil
	if err := verifiedRepair(true, repair, check); err != nil || checks != 2 {
		t.Fatalf("retry: %v", err)
	}
}
