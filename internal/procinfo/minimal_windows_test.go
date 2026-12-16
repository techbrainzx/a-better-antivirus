package procinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The kernel's own processes that run no program are told apart by their
// names in the kernel's list: this test program has its own file's name,
// and Registry (always there since Windows 10 1803) is minimal.
func TestKernelsOwnProcessesAreMinimal(t *testing.T) {
	ps, err := SystemProcesses(nil)
	if err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getpid())
	var mine, registry *SysProcess
	var minimal []string
	for i := range ps {
		p := &ps[i]
		if p.PID == me {
			mine = p
		}
		if p.Name == "Registry" {
			registry = p
		}
		if p.Minimal() {
			minimal = append(minimal, p.Name)
		}
	}
	if mine == nil || !strings.EqualFold(mine.Name, filepath.Base(os.Args[0])) {
		t.Fatalf("this program's name in the kernel's list: %+v, want %s", mine, filepath.Base(os.Args[0]))
	}
	if mine.Minimal() {
		t.Fatal("this program was taken for one of the kernel's own")
	}
	if registry == nil || !registry.Minimal() {
		t.Fatalf("Registry: %+v", registry)
	}
	t.Logf("minimal: %v", minimal)
	// A program that only borrows one of their names isn't one of them.
	fake := SysProcess{PID: 9999, PPID: me, Name: "Memory Compression"}
	if fake.Minimal() {
		t.Fatal("a program named Memory Compression, started by another program, was taken for the kernel's own")
	}
}
