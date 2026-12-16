package classify

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A reader whose program ABA couldn't name (it was exiting when ABA
// looked) is never said to be the kernel's read over the network: that's
// only the System process's (Windows' 4; 0 elsewhere). Test beta.19:
// certutil.exe, started on the bait by an unsigned program, got "read by
// the kernel: usually a remote read over a network share (SMB)".
func TestUnnamedReaderIsNotTheKernel(t *testing.T) {
	c := &Classifier{Env: DefaultEnv()}
	v := c.Final("", 1196, Bait{ID: "documents-passwords"}, provenance.Result{})
	if w := strings.Join(v.Reasons, " "); strings.Contains(w, "kernel") || !strings.Contains(w, "already exited") {
		t.Fatalf("a program that was exiting: %q", v.Reasons)
	}
	system := uint32(0)
	if runtime.GOOS == "windows" {
		system = 4
	}
	if v := c.Final("", system, Bait{ID: "documents-passwords"}, provenance.Result{}); !strings.Contains(strings.Join(v.Reasons, " "), "kernel") {
		t.Fatalf("the system's own read: %q", v.Reasons)
	}
}
