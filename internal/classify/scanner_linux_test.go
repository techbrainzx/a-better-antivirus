package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A virus scanner (or desktop search) is left alone only as the program its
// package installed: a program of the same name anywhere else is an
// ordinary unknown program, judged as any.
func TestScannerByItsPackageNotItsName(t *testing.T) {
	for _, c := range []struct {
		what    string
		image   string
		parent  uint32
		ignored bool
	}{
		{"clamscan in your own bin folder, typed", "/home/u/bin/clamscan", 20, false},
		{"clamscan in your own bin folder, from the system", "/home/u/bin/clamscan", 1, false},
		{"a clamscan installed by hand in a root folder", "/usr/local/bin/clamscan", 1, false},
		{"the packaged clamscan", "/usr/bin/clamscan", 1, true},
		{"the packaged clamscan, typed", "/usr/bin/clamscan", 20, true},
	} {
		procs := session()
		procs[30] = proc{parent: c.parent, image: c.image, args: []string{"clamscan", "-r", "/home/u"}, tty: 34819}
		world(t, procs)
		v, _ := verdict(30, c.image)
		if v.Ignored != c.ignored {
			t.Errorf("%s: ignored %v, want %v (%v %q)", c.what, v.Ignored, c.ignored, v.Tier, v.Reasons)
		}
		if !c.ignored && v.Tier == config.TierInfo {
			t.Errorf("%s: %v %q", c.what, v.Tier, v.Reasons)
		}
	}
}

// Showing the packaged virus scanner earns its pass no more (see
// procinfo.ExeChanged).
func TestScannerShownAfterStartIsNotVouched(t *testing.T) {
	procs := session()
	procs[31] = proc{parent: 1, image: "/usr/bin/clamscan", args: []string{"clamscan", "-r", "/home/u"}}
	world(t, procs)
	view.Changed = func(pid uint32) string {
		if pid == 31 {
			return "the program it shows (/usr/bin/clamscan) isn't the one it was started as (/var/tmp/x)"
		}
		return ""
	}
	if v, _ := verdict(31, "/usr/bin/clamscan"); v.Ignored || v.Tier != config.TierCritical {
		t.Fatalf("a program showing the packaged clamscan: %v ignored %v %q", v.Tier, v.Ignored, v.Reasons)
	}
}
