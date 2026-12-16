//go:build !windows

package service

// No fast watch here (macOS and Linux hear of reads as they happen: see
// docs/test-runs/2026-12-10-realdata-fast.md).
var (
	fastStart       fastStarter
	fastNT, fastDOS func(string) string
	fastSpellings   func(string) []string
)

func (s *server) recAudited(string) bool { return true }
