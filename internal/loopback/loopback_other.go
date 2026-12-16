//go:build !windows

package loopback

// Current is nil here: on macOS and Linux a read through a share of this
// computer is a read by the file server's own process, which the watches
// already see (see docs/test-runs/2026-12-10-realdata-fast.md).
func Current() *Hosts { return nil }

// ServerOpens: no file server's list to read here.
func ServerOpens(path string) ([]ServerOpen, error) { return nil, nil }

// Sessions: none here.
func Sessions() []Session { return nil }

// CloseServerOpen: nothing to close here.
func CloseServerOpen(id uint32) error { return nil }
