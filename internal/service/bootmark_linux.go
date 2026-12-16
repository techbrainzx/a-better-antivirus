package service

import (
	"os"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
)

// bootMark names this boot of the computer: the kernel's boot id ("" if it
// can't be read: then nothing kept is believed).
func bootMark() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// keptRecord is the record kept across a restart: the start record (made
// in startsBegin, which hands it what was kept).
func (s *server) keptRecord() *netrec.Record { return s.startRec }
