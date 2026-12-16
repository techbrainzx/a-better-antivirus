//go:build !windows

package service

import "os/exec"

func hideChild(c *exec.Cmd) {}
