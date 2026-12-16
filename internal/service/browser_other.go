//go:build !windows

package service

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// VisibleWindow: the browser host policy is Windows only for now (see
// engine's host.go), so this is never needed elsewhere.
func (s *server) VisibleWindow(pids []uint32) (visible, known bool) { return false, false }

// HandleHolders: Windows only.
func (s *server) HandleHolders(pids []uint32) []procinfo.Holder { return nil }

// SuspendTreeSparing freezes root and what it started, leaving out what
// spare keeps (the hidden-desktop trap: the browser a program started with
// a debugging port, which may be your own window) and ABA itself.
func (s *server) SuspendTreeSparing(root uint32, spare func(pid uint32, image string) bool) []uint32 {
	return procinfo.SuspendTreeExcept(root, nil, func(pid uint32) bool {
		img, err := procinfo.ImagePath(pid)
		return err == nil && !s.eng.Own(pid) && !spare(pid, img)
	})
}
