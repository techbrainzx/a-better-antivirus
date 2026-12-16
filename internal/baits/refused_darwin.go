package baits

import (
	"errors"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Refused reports whether err is macOS's privacy protection (TCC) keeping
// ABA out of a folder: "operation not permitted" (EPERM), where an ordinary
// lack of rights is "permission denied" (EACCES). macOS 27 refuses some
// folders in ~/Library/Application Support even to the installer running as
// root (issue #102); the service, once it has Full Disk Access, may make
// them. (A folder locked with chflags gets EPERM too: also nothing ABA can
// do anything about but wait.)
func Refused(err error) bool { return errors.Is(err, syscall.EPERM) }

// SetupWaitingWhy: nothing waits here, or (macOS) the waiting baits are said
// in the planting step's own words (install.waitingWords).
func SetupWaitingWhy(*config.State, config.UserInfo) string { return "" }

// LeftBehindHint: nothing more to say about baits uninstalling left (macOS
// says it with removedWords's own words).
func LeftBehindHint() string { return "" }
