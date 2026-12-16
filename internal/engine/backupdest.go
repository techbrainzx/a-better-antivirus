package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

type backupDestinations interface {
	BackupDest(pid uint32, start int64, cmd string) (config.BackupDest, bool)
}

// destNow rechecks the command and process identity across a bounded look.
// No lookup by PID for exited readers, even when that PID has been reused.
func (e *Engine) destNow() func(uint32, string) (config.BackupDest, bool) {
	s, ok := e.Ops.(backupDestinations)
	if !ok {
		return nil
	}
	return func(pid uint32, cmd string) (config.BackupDest, bool) {
		ct := e.Ops.CreateTime(pid)
		if ct <= 0 || pid == 0 || cmd == "" || e.Ops.CommandLine(pid) != cmd {
			return config.BackupDest{}, false
		}
		d, ok := s.BackupDest(pid, ct, cmd)
		if !ok || !d.Valid() || e.Ops.CommandLine(pid) != cmd || e.Ops.CreateTime(pid) != ct {
			return config.BackupDest{}, false
		}
		e.noteDest(pid, ct, cmd, d)
		return d, true
	}
}

// A non-nil destination with no ID tells It's mine that this run can
// only be released once. It cannot furnish a permanent destination pin.
func (e *Engine) captureDestination(cls *classify.Classifier, pid uint32, ct int64, cmd string, gone bool) *config.BackupDest {
	if cls == nil || cls.DestNow == nil {
		return nil
	}
	kind, _ := classify.BackupDestination(cmd)
	if kind == "" {
		return &config.BackupDest{} // no reliable destination operand
	}
	if !gone && ct > 0 && e.Ops.CreateTime(pid) == ct {
		if d, ok := cls.DestNow(pid, cmd); ok && e.Ops.CreateTime(pid) == ct {
			return &d
		}
	}
	return &config.BackupDest{Kind: kind}
}
