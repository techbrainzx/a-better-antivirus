package service

import (
	"os"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A bait reader is passed on by when it started (read while the kernel
// holds it): one that exits meanwhile, its number given to another program,
// never gets that one touched.
func TestReaderStart(t *testing.T) {
	me := uint32(os.Getpid())
	ct, err := procinfo.CreateTime(me)
	if err != nil {
		t.Skip(err)
	}
	if c, gone := readerStart(me); c != ct || gone {
		t.Fatalf("running: %d %v, want %d", c, gone, ct)
	}
	if c, gone := readerStart(4000000001); c != 0 || !gone {
		t.Fatalf("exited: %d %v", c, gone)
	}
}
