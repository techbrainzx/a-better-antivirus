package service

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// After macOS dropped events, every process the start record has as
// running is looked at again (netrec.Record.RecheckLiving): one whose second
// exec was among them is named by what it runs now, not by its first
// program. It runs apart from eslogger's reader (which must never wait: a
// slow reader is what makes macOS drop), one at a time; gaps during a look
// ask for one more.
var recheckBusy, recheckAgain atomic.Bool

func (s *server) recheckLiving() {
	recheckAgain.Store(true)
	if s.startRec == nil || !recheckBusy.CompareAndSwap(false, true) {
		return
	}
	go s.safe("start record look after dropped events", func() {
		for recheckAgain.Swap(false) {
			if checked, fixed, ex := s.startRec.RecheckLiving(lookLiving); fixed > 0 {
				s.log.Printf("start record: after events were missed, %d of %d running process(es) ran another program than the record had: now named by what they run (%s)", fixed, checked, strings.Join(ex, "; "))
			}
		}
		recheckBusy.Store(false)
		if recheckAgain.Load() {
			s.recheckLiving() // (a gap between the last look and now)
		}
	})
}

// lookLiving is what pid runs now (proc_pidpath) and when it started; ok
// false when it has ended.
func lookLiving(pid uint32) (string, time.Time, bool) {
	start, err := procinfo.StartedAt(pid)
	if err != nil {
		return "", time.Time{}, false
	}
	path, err := procinfo.ImagePath(pid)
	if err != nil {
		return "", time.Time{}, false
	}
	if again, err := procinfo.StartedAt(pid); err != nil || !again.Equal(start) {
		return "", time.Time{}, false // (it ended while looked at, and the number was given again)
	}
	return path, start, true
}
