package service

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// ExitedInfo is what's left of a process that has exited but is still on
// the system's books: its start, program and what started it (the
// engine's readergone.go).
func (s *server) ExitedInfo(pid uint32) (procinfo.ExitedProcess, bool) {
	return procinfo.ExitedInfo(pid)
}
