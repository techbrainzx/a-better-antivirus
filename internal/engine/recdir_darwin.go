package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// (What the kernel said of the process as it started, kept a while after
// it ends: the same process only when it started at ct.)
func init() {
	recordedDir = func(pid uint32, ct int64) string {
		r, ok := procinfo.Recent(pid)
		if !ok || ct == 0 || r.Start != ct {
			return ""
		}
		return r.Cwd
	}
}
