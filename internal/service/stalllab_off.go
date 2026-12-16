//go:build !stalllab

package service

// stallLabBuild: releases have no stall test (see stalllab_on.go).
const stallLabBuild = false

func (s *server) stallLab(done <-chan struct{}) {}
