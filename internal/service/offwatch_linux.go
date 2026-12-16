package service

import (
	"os/exec"
	"strings"
)

// systemGoingDown: systemd says the computer is shutting down or
// restarting.
func systemGoingDown() bool {
	out, _ := exec.Command("systemctl", "is-system-running").Output()
	return strings.TrimSpace(string(out)) == "stopping"
}
