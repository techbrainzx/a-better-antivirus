package service

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// stillFrozen reports whether the record f of a frozen process is still
// about a running process: its number, started when it was (a number used
// again since is another process). A record without its start (a look that
// failed when it was frozen) must also still run the same program, or a
// number used again after a restart keeps it ("2 processes frozen" for
// processes long gone).
func stillFrozen(f config.FrozenProcess, alive func(pid uint32, createTime int64) bool, image func(pid uint32) (string, error)) bool {
	if !alive(f.PID, f.CreateTime) {
		return false
	}
	if f.CreateTime != 0 || f.Image == "" {
		return true
	}
	img, err := image(f.PID)
	return err == nil && paths.Same(img, f.Image)
}

// orphanGrace: a catch records what it froze a moment before its alert's
// file is written; a frozen process is only an orphan once its catch has had
// this long to be saved.
const orphanGrace = 2 * time.Minute

// orphanFrozen splits what's on record as frozen into what a catch still
// holds and the orphans: frozen for a catch whose file is gone (deleted from
// History by hand, or never saved: a full disk). Nothing in the app shows an
// orphan, or lets it go, so the health check lets it run again: a frozen
// program nobody can see or answer is the one outcome ABA must never leave
// behind. An entry with no alert ID is left as it is.
func orphanFrozen(frozen []config.FrozenProcess, now time.Time, gone func(alertID string) bool) (keep, orphans []config.FrozenProcess) {
	for _, f := range frozen {
		if f.AlertID != "" && now.Sub(f.Since) > orphanGrace && gone(f.AlertID) {
			orphans = append(orphans, f)
			continue
		}
		keep = append(keep, f)
	}
	return keep, orphans
}

// frozenNames is "zsh (pid 694), cat (pid 1880)" for a log line.
func frozenNames(fs []config.FrozenProcess) string {
	out := ""
	for i, f := range fs {
		if i > 0 {
			out += ", "
		}
		out += fmt.Sprintf("%s (pid %d)", filepath.Base(f.Image), f.PID)
	}
	return out
}
