//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

// detach puts cmd in a session of its own: a Ctrl-C at setup's terminal
// doesn't reach it.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
