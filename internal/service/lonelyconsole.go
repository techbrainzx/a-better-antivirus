package service

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A console window's host (Windows' conhost.exe) is frozen with the console
// program it serves when a catch freezes that program's tree. Once that
// program is gone (ended by "Not mine", "End it", or by anything else), the
// host would close by itself, but frozen it can't: test beta.19 found one
// frozen for half an hour after everything else of its catch was ended
// (6 of 6 threads, "1 process frozen" in aba status, through every later
// "Not mine" and "aba kill"). So a frozen console host on record whose
// console program has exited is let go: it then closes by itself, or keeps
// serving another program still attached to it (which, if frozen, stays
// frozen). A frozen program nobody can answer is the one outcome ABA must
// never leave behind.

// consoleHost reports whether image is a console window's host.
func consoleHost(image string) bool {
	return strings.EqualFold(filepath.Base(strings.ReplaceAll(image, `\`, "/")), "conhost.exe")
}

// lonelyConsoles splits what's on record as frozen into what stays and the
// console hosts still there (alive) whose console program is gone
// (ownerGone).
func lonelyConsoles(frozen []config.FrozenProcess, alive func(pid uint32, createTime int64) bool, ownerGone func(pid uint32) bool) (keep, lonely []config.FrozenProcess) {
	for _, f := range frozen {
		if consoleHost(f.Image) && alive(f.PID, f.CreateTime) && ownerGone(f.PID) {
			lonely = append(lonely, f)
			continue
		}
		keep = append(keep, f)
	}
	return keep, lonely
}

// consoleOwnerGone: what started the console host (its console program) has
// exited. procinfo.Ancestors stops at a parent whose number is someone
// else's by now, so that counts as gone too.
func consoleOwnerGone(pid uint32) bool { return len(procinfo.Ancestors(pid, 1)) == 0 }

var errNothingLonely = errors.New("no lonely console host")

// letGoLonelyConsoles lets go of frozen console hosts whose console program
// is gone (see above), whoever ended that program (ABA, or anything else:
// the service's one-minute beat looks too). Reports whether it let go of
// any.
func (s *server) letGoLonelyConsoles() bool {
	var lonely []config.FrozenProcess
	config.UpdateState(func(st *config.State) error {
		var keep []config.FrozenProcess
		keep, lonely = lonelyConsoles(st.Frozen, procinfo.Alive, consoleOwnerGone)
		if len(lonely) == 0 {
			return errNothingLonely // (nothing written)
		}
		st.Frozen = keep
		return nil
	})
	for _, f := range lonely {
		procinfo.Resume(f.PID)
		s.log.Printf("let go of %s (pid %d): frozen for alert %s, and the console program it served has exited, so it would stay frozen with nothing to show", f.Image, f.PID, f.AlertID)
	}
	return len(lonely) > 0
}
