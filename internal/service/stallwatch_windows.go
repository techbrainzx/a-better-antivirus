package service

import (
	"os/exec"
	"syscall"
)

// hideChild: no console window for the watch (createNoWindow).
func hideChild(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
