//go:build !linux

package procinfo

import "errors"

// KeepOffline is Linux's (a control group the firewall drops): other systems
// keep a program offline by its file (Windows) or not up front (macOS).
func KeepOffline(pid uint32) error { return errors.ErrUnsupported }

// IsOffline: never, outside Linux.
func IsOffline(pid uint32) bool { return false }

// LetOnline: nothing to do outside Linux.
func LetOnline(pid uint32) error { return nil }

// Offlined: none outside Linux.
func Offlined() []uint32 { return nil }
