//go:build !darwin && !windows

package baits

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// Refused: only macOS and Windows have protections that refuse folders to an
// administrator for a while (see refused_darwin.go, refused_windows.go).
// Elsewhere an error planting a bait is a real one (on Linux, EPERM can be
// SELinux: #60).
func Refused(err error) bool { return false }

// SetupWaitingWhy: nothing waits here, or (macOS) the waiting baits are said
// in the planting step's own words (install.waitingWords).
func SetupWaitingWhy(*config.State, config.UserInfo) string { return "" }

// LeftBehindHint: nothing more to say about baits uninstalling left (macOS
// says it with removedWords's own words).
func LeftBehindHint() string { return "" }
