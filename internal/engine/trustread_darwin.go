package engine

import (
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

const (
	trustSudo      = "/usr/bin/sudo"
	trustSecurity  = "/usr/bin/security"
	trustLaunchctl = "/bin/launchctl"
)

// trustRead reports whether oa, a read of the login keychain, is the
// trust-read chain's own (trustread.go): the reader is /usr/bin/security,
// Apple's own code by what runs; its command line, where it can be seen,
// is exactly `security dump-trust-settings`; and what started it is the
// process the service registered (by its number and start time, never a
// parent someone else named), which is /usr/bin/sudo, Apple's own. Or the
// whole Mac's look: /usr/bin/security itself registered by the service,
// whose command line, where it can be seen, is exactly `security
// dump-trust-settings -d`.
func (e *Engine) trustRead(oa *detect.Access, image string) bool {
	if oa == nil || oa.Real == nil || image != trustSecurity {
		return false
	}
	ok, why := e.trustReadWhy(oa, image)
	if !ok {
		// (Mac look on 4h, line 5: the log said only "noted (warn)".)
		e.Ops.Logf("%s (pid %d): not ABA's own look at your trusted certificates: %s", image, oa.PID, why)
	}
	return ok
}

func (e *Engine) trustReadWhy(oa *detect.Access, image string) (bool, string) {
	if !classify.SystemTool(image, e.verifyRunning(oa.PID, image)) {
		return false, "not Apple's own code by what ran"
	}
	ct := readerCT(e.Ops, oa)
	if ct == 0 {
		// (Ended, and gone, before its read was judged, with no start in
		// the event: the record of process starts has it. Mac look on 4h,
		// line 5: a read heard 284 ms late, "its start isn't known", so
		// ABA's own look was "noted (warn)".)
		if rct, img := e.Ops.StartOf(oa.PID, oa.Time); img == "" || img == image {
			ct = rct
		}
	}
	if ct == 0 {
		return false, fmt.Sprintf("its start isn't known (registered %v)", e.trustRegistered(oa.PID))
	}
	// (The whole Mac's look: security itself, started and registered by
	// the service, by its number and start time.)
	direct := e.trustStarted(oa.PID, ct)
	cmd := e.Ops.RecordedCommandLine(oa.PID, ct)
	if cmd == "" && !oa.Exited {
		cmd = e.Ops.CommandLine(oa.PID)
	}
	if cmd != "" && !trustArgs(cmdline.Args(cmd), direct) {
		return false, fmt.Sprintf("its command %q (registered itself: %v, start %d, registered %v)", cmd, direct, ct, e.trustRegistered(oa.PID))
	}
	if direct {
		return true, ""
	}
	anc := e.Ops.Lineage(oa.PID, ct)
	if len(anc) == 0 {
		if e.Ops.CreateTime(oa.PID) != ct {
			return false, fmt.Sprintf("not registered itself (start %d), gone, and no record of what started it", ct)
		}
		anc = e.Ops.Ancestors(oa.PID)
	}
	if len(anc) == 0 {
		return false, "no record of what started it"
	}
	p := anc[0]
	if p.Claimed != "" || !e.trustStarted(p.PID, p.CreateTime) {
		return false, fmt.Sprintf("not registered itself (start %d, registered %v), and what started it, %s (pid %d, start %d, ended %v, registered %v), isn't the registered chain", ct, e.trustRegistered(oa.PID), p.Image, p.PID, p.CreateTime, p.Exited, e.trustRegistered(p.PID))
	}
	// (The registered process is launchctl until it becomes sudo, the same
	// process: the record of process starts may still name launchctl.)
	switch {
	case strings.EqualFold(p.Image, trustSudo):
	case strings.EqualFold(p.Image, trustLaunchctl):
	default:
		return false, "started by " + p.Image
	}
	if !classify.SystemTool(p.Image, e.Ops.Verify(p.Image)) {
		return false, p.Image + " isn't Apple's own"
	}
	return true, ""
}
