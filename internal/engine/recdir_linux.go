package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// (ABA's record of process starts: the folder it was started in.)
func init() {
	recordedDir = func(pid uint32, ct int64) string {
		if ct == 0 {
			return ""
		}
		x, ok := procinfo.RecordedExecAt(pid, ct)
		if !ok {
			return ""
		}
		return x.Cwd
	}
}
