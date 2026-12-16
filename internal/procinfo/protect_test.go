package procinfo

import (
	"os"
	"testing"
)

func TestProtected(t *testing.T) {
	if !Protected(uint32(os.Getpid())) {
		t.Fatal("this process isn't protected")
	}
	const helper = 0x7ffffff0 // (no such process)
	if Protected(helper) {
		t.Fatal("a pid nobody marked is protected")
	}
	Protect(helper)
	if !Protected(helper) {
		t.Fatal("Protect didn't mark it")
	}
	Unprotect(helper)
	if Protected(helper) {
		t.Fatal("Unprotect didn't unmark it")
	}
}

// Suspend refuses ABA's own processes on every system (a pid that doesn't
// exist would fail anyway, so a marked one is checked by its error).
func TestSuspendRefusesProtected(t *testing.T) {
	const helper = 0x7ffffff1
	Protect(helper)
	defer Unprotect(helper)
	if err := Suspend(helper); err == nil {
		t.Fatal("Suspend of a protected pid succeeded")
	}
	if err := Suspend(uint32(os.Getpid())); err == nil {
		t.Fatal("Suspend of this process succeeded")
	}
}
