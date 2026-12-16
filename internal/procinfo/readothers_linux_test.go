package procinfo

import (
	"os"
	"testing"
)

func TestCapEffHas(t *testing.T) {
	full := "Name:\tx\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n"
	noTrace := "CapEff:\t00000000a80425fb\n" // (a container's usual powers)
	if !capEffHas(full, capSysPtrace) || capEffHas(noTrace, capSysPtrace) || capEffHas("CapEff:\t0000000000000000\n", capSysPtrace) || capEffHas("", capSysPtrace) {
		t.Fatal("capEffHas")
	}
	t.Logf("uid %d, can look into other programs: %v", os.Geteuid(), CanReadOthers())
	// A program not run as root has no such power.
	if os.Geteuid() != 0 && CanReadOthers() {
		t.Fatal("not root, yet able to read others")
	}
}
