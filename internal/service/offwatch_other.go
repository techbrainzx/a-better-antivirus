//go:build !linux

package service

// systemGoingDown: Windows says so through the service's control (see
// goingDown); on macOS, a shutdown is told apart from a stop by when the
// Mac started (package offwatch).
func systemGoingDown() bool { return false }
