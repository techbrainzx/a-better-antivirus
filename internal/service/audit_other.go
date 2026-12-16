//go:build !windows

package service

// watchAudit: only Windows has a system audit policy ABA relies on (macOS
// and Linux tell the service about opens by other means).
func (s *server) watchAudit(done <-chan struct{}) {}

// linkCheck: only Windows has notification buttons another program could
// answer instead of ABA (notify.LinkTakenOver).
func (s *server) linkCheck() {}
