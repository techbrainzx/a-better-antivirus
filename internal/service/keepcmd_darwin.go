package service

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/eswatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// commandSeen keeps the command line a copy or archive tool (ditto, rsync,
// cp, tar, zip) or a script host (bash, python3, osascript) was started
// with on the start record, from its exec event: one that quits before ABA
// looks at its read still has its exact command, the sources and the
// destination, or the script, a backup you said was yours is told by
// (RecordedCommandLine). Only for those: the record keeps few.
func (s *server) commandSeen(x eswatch.Exec) {
	p := x.Proc
	if s.startRec == nil || p.PID == 0 || p.Started.IsZero() || len(x.Args) == 0 || !(classify.CopyTool(p.Image) || classify.ScriptHost(p.Image)) {
		return
	}
	s.startRec.SawCommandLine(p.PID, p.Started, procinfo.JoinArgs(procinfo.RedactSecrets(x.Args)))
}
