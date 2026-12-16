package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// reportSure ends a chain at the first link only the start reports name;
// a link of the running tree, or one the kernel confirms, is kept.
func TestReportSure(t *testing.T) {
	chain := []procinfo.Ancestor{{PID: 1, Unconfirmed: true}, {PID: 2, Recorded: true}, {PID: 3, Recorded: true, Unconfirmed: true}, {PID: 4}}
	c, u := reportSure(chain)
	if len(c) != 2 || u == nil || u.PID != 3 {
		t.Fatalf("%v %v", c, u)
	}
	if c, u := reportSure(chain[:2]); len(c) != 2 || u != nil {
		t.Fatalf("%v %v", c, u)
	}
}
