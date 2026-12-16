package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A password window whose starters have exited and are known only from
// ABA's record (recorded_unix.go) has no live process behind it, so it is
// never "started by the system for an administrator": a record link has no
// PID of its own (0), and the kernel's PID 0 runs as root. Mac test
// 2026-12-14: Poseidon's dialog and its dscl -authonly were left alone that
// way once the stealer itself had quit.
func TestPromptExitedStarterIsNotRoot(t *testing.T) {
	for _, kind := range []PromptKind{PromptWindow, PromptCheck} {
		procs := session()
		procs[41] = osaWindow(1)
		if kind == PromptCheck {
			procs[41] = dsclCheck(1)
		}
		world(t, procs)
		view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
			if pid == 41 {
				return []procinfo.Ancestor{{PID: 40, Image: "/bin/sh", Exited: true}}
			}
			return nil
		}
		oldRoot := promptRoot
		promptRoot = func(pid uint32) bool { return pid <= 1 } // the kernel (0) and launchd (1), as on a real Mac
		v := JudgePrompt(41, procs[41].image, kind)
		promptRoot = oldRoot
		if v.Level == PromptQuiet {
			t.Errorf("kind %d: left alone as an administrator's (%q); an exited starter on record is nobody's", kind, v.Reasons)
		}
	}
}
