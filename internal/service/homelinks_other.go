//go:build !linux

package service

// homeLinks: only Linux has homes behind a link to take care of (macOS's
// other names are fixed: paths.PlainDarwin; Windows': paths.PlainWindows).
func (s *server) homeLinks() {}
