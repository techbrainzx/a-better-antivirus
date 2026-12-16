package service

import (
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
)

// bootMark names this boot of the Mac: its boot session's id, else when it
// started ("" if neither can be read: then nothing kept is believed).
func bootMark() string {
	if id, err := unix.Sysctl("kern.bootsessionuuid"); err == nil && id != "" {
		return id
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil {
		return "t" + strconv.FormatInt(tv.Nano()/1000, 10)
	}
	return ""
}

// keptRecord is the record kept across a restart: the start record.
func (s *server) keptRecord() *netrec.Record { return s.startRec }
