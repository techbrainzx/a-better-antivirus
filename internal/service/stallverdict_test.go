package service

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestStallVerdict(t *testing.T) {
	for _, c := range []struct {
		name string
		e    stallEvidence
		want string
		why  string
	}{
		// The 2026-12-10 line: 16 s steady, 10.5 s wall, 368 switches a second.
		{"clocks apart", stallEvidence{mono: 16 * time.Second, wall: 10500 * time.Millisecond, perSec: 368, switchesKnown: true}, config.StallComputer, "wall clock moved 10.5 s"},
		{"watch held up too", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true, watchOn: true, watchLate: 14 * time.Second}, config.StallComputer, "outside watch"},
		{"nothing ran", stallEvidence{mono: 10 * time.Second, wall: 10 * time.Second, perSec: 3, switchesKnown: true}, config.StallComputer, "hardly anything ran"},
		{"Go stopped it", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true, goStop: 8 * time.Second}, config.StallService, "Go runtime"},
		{"watch on time", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true, watchOn: true, watchLate: 0}, config.StallService, "ran on time"},
		{"watch a little late", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true, watchOn: true, watchLate: 1200 * time.Millisecond}, config.StallService, "ran on time"},
		{"no watch", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true}, config.StallUnknown, "aba diagnose stalls on"},
		// The 2026-12-10 VM held by its host for 50 s: clocks together, the
		// readings around it busy (the seconds before, the catch-up after),
		// but over the gap itself the PC did next to nothing.
		{"VM held", stallEvidence{mono: 53 * time.Second, wall: 53 * time.Second, perSec: 9436, switchesKnown: true, busyKnown: true, busyGap: 0.03, busyBefore: 1.4}, config.StallComputer, "nothing else on it ran either"},
		{"PC busy meanwhile", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true, busyKnown: true, busyGap: 1.2, busyBefore: 1.4}, config.StallUnknown, "aba diagnose stalls on"},
		{"idle PC, not told apart", stallEvidence{mono: 15 * time.Second, wall: 15 * time.Second, perSec: 900, switchesKnown: true, busyKnown: true, busyGap: 0, busyBefore: 0.001}, config.StallUnknown, "aba diagnose stalls on"},
	} {
		got, why := stallVerdict(c.e)
		if got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("%s: %s (%s), want %s (%q)", c.name, got, why, c.want, c.why)
		}
		if s := verdictSay(got, why, c.e.mono.Seconds()); !strings.HasSuffix(s, " ("+why+")") || !strings.Contains(s, fmt.Sprintf("about %.0f s", c.e.mono.Seconds())) {
			t.Errorf("%s: %q", c.name, s)
		}
	}
	if s := verdictSay(config.StallComputer, "x", 50); !strings.HasPrefix(s, "the whole PC (or virtual machine) was paused for about 50 s, not only ABA") {
		t.Errorf("%q", s)
	}
}
