//go:build !windows

package service

// instantPauseWords: only Windows' instant guards pause on a slow PC (see
// shed_windows.go); macOS and Linux say dropped events under Watching baits.
func (s *server) instantPauseWords() (string, bool) { return "", false }
