//go:build !darwin

package service

import "time"

// watchStuckSince: only the Mac's watch hands every event to one reader in
// turn (eswatch); see hangCheck.
func (s *server) watchStuckSince() time.Time { return time.Time{} }
