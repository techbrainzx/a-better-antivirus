package service

import (
	"fmt"
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// ranFingerprint: the fingerprint of the program file process pid (started
// at ct) runs: the very file running (/proc/<pid>/exe, even one replaced
// or deleted since), whatever is at image now. ok false: it can't be read
// (the process is gone).
func (s *server) ranFingerprint(pid uint32, ct int64, image string) (fp string, size int64, ok bool) {
	if c, err := procinfo.CreateTime(pid); err != nil || (ct != 0 && c != ct) {
		return "", 0, false
	}
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	fi, err := os.Stat(exe)
	if err != nil {
		return "", 0, false
	}
	h, err := procinfo.FileSHA256(exe)
	if err != nil || h == "" {
		return "", 0, false
	}
	if c, err := procinfo.CreateTime(pid); err != nil || (ct != 0 && c != ct) {
		return "", 0, false // (its number went to another program meanwhile)
	}
	return h, fi.Size(), true
}
