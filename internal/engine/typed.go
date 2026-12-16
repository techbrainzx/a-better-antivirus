package engine

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// What's left of the typed-twice rules (round 2, 2026-12-14): a command
// typed at a terminal is no longer judged apart. One look, then the same
// rules for everyone: see budget.go and docs/typed-and-budget.md. These
// are the pieces still in use.

// copyName is a program's name for the tool lists: its file name, lower
// case, without .exe; macOS's rsync.samba and rsync.openrsync are rsync.
func copyName(image string) string {
	n := strings.ToLower(baseName(image))
	n = strings.TrimSuffix(n, ".exe")
	if strings.HasPrefix(n, "rsync.") {
		n = "rsync"
	}
	return n
}

// parentDir is the folder above p, whichever separator it uses (p itself
// at the top).
func parentDir(p string) string {
	q := strings.TrimRight(p, `\/`)
	i := strings.LastIndexAny(q, `\/`)
	switch {
	case q == "" || i < 0:
		return p
	case i == 0:
		return q[:1]
	case i == 2 && q[1] == ':':
		return q[:3]
	}
	return q[:i]
}

// typedWarning: a's a warning about a command typed at a terminal (not a
// coding agent's), which one command's later baits join (see handle) until
// the budget holds it (budget.go).
func typedWarning(a *alerts.Alert) bool {
	return a.Verdict.Typed && a.Verdict.Agent == "" && a.Tier != config.TierCritical
}

// typedWindowOf is classify's TypedWindow, for a read put down to a shell
// (see handle; a variable for the tests).
var typedWindowOf = func(cls *classify.Classifier, pid uint32, image string) (string, bool) {
	return cls.TypedWindow(pid, image)
}
