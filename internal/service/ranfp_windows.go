package service

import (
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// ranFingerprint: the fingerprint of the program file process pid (started
// at ct) runs. Windows doesn't let a running program's file be written
// over or deleted (renamed, the name the process gives follows it), so the
// file at image is the one running. ok false: the process is gone.
func (s *server) ranFingerprint(pid uint32, ct int64, image string) (fp string, size int64, ok bool) {
	if c, err := procinfo.CreateTime(pid); err != nil || (ct != 0 && c != ct) {
		return "", 0, false
	}
	fi, err := os.Stat(image)
	h := s.Hash(image)
	if err != nil || h == "" {
		return "", 0, false
	}
	return h, fi.Size(), true
}
