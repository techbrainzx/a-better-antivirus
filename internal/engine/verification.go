package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// matchesAccess decides whether this event belongs to the registered reader
// before any normal alert handling is skipped. A queued event can predate the
// current owner of its PID. Use the event's identity and original timestamp.
func (r *TestRequest) matchesAccess(oa *detect.Access, created int64) bool {
	if r == nil || r.PID == 0 || oa.PID != r.PID || oa.Real != nil || oa.Time.Before(r.Since) {
		return false
	}
	if r.Created == 0 && r.Target == "" && r.Result == nil && r.OnFailure == nil && r.Reserved.IsZero() {
		// Older manual clients send no process start time or file path.
		// They can display a test, but never produce verification evidence.
		return oa.Op == detect.OpRead
	}
	return r.Created != 0 && created == r.Created &&
		oa.Op == detect.OpRead && r.matchesRead(oa.Time, oa.Path)
}

func (r TestRequest) matchesRead(at time.Time, path string) bool {
	return !r.Since.IsZero() && !at.Before(r.Since) && r.Target != "" && paths.Same(path, r.Target)
}

// VerifiesOpen identifies the exact gated reader for the service's early
// per-process network decision. A legacy PID-only marker is insufficient.
func (r *TestRequest) VerifiesOpen(pid uint32, created int64, path string, op detect.Op, at time.Time) bool {
	return r != nil && r.Created != 0 && r.matchesAccess(&detect.Access{PID: pid, Path: path, Op: op, Time: at}, created)
}

// Outcome is shared by the service's in-memory result and the CLI's saved
// alert. A PID alone can match an old test, and an alert alone proves no freeze.
func (r TestRequest) Outcome(a *alerts.Alert) string {
	if a == nil || !a.Test || a.Kind != alerts.KindTest || a.Process == nil ||
		r.PID == 0 || a.Process.PID != r.PID || r.Created == 0 || a.Process.CreateTime != r.Created ||
		a.Time.Before(r.Since) {
		return config.TestMissed
	}
	for _, h := range a.Baits {
		if h.ID != "" && h.Access == "read" && r.matchesRead(h.Time, h.Path) {
			if a.Did(config.ActionFreeze) {
				return config.TestPassed
			}
			return config.TestNotFrozen
		}
	}
	return config.TestMissed
}
