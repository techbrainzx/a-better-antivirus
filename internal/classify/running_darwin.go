package classify

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// RunningSig says who made the code pid runs, image being its name: the
// kernel's own account of the running code, not only the file now at that
// name (see provenance.ForRunning). file checks the file at image (nil:
// provenance.Verify). The process is the one the watcher last reported with
// that number where that's another start than what runs with it now (it
// exited, or the number is someone else's).
func RunningSig(pid uint32, image string, file func() provenance.Result) provenance.Result {
	if file == nil {
		file = func() provenance.Result { return provenance.Verify(image) }
	}
	ct, _ := procinfo.LiveCreateTime(pid)
	if r, ok := procinfo.Recent(pid); ok && r.Start != 0 && (ct == 0 || ct != r.Start) {
		ct = r.Start
	}
	c := procinfo.CodeOf(pid, ct)
	var started time.Time
	if ct != 0 {
		started = time.UnixMicro(ct) // (CreateTime's unit on macOS)
	}
	return provenance.ForRunning(image, provenance.Code{Known: c.Known, CDHash: c.CDHash, Flags: c.Flags,
		Platform: c.Platform, TeamID: c.TeamID, SigningID: c.SigningID}, started, file)
}

// verifyRunning is v.Running, or the file at image without it.
func (v procView) verifyRunning(pid uint32, image string) provenance.Result {
	if v.Running == nil || pid == 0 {
		return v.Verify(image)
	}
	return v.Running(pid, image)
}
