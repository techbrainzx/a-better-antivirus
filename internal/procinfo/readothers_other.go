//go:build !linux

package procinfo

// CanReadOthers: Windows (the service as SYSTEM, with the debug privilege,
// reads every program but a protected one) and macOS (where an environment
// that can't be read never counts) need no check.
func CanReadOthers() bool { return true }
