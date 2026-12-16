package notify

import (
	"os"
	"os/exec"
)

// appCommand: the popup is a unit of its own that ends with it, and has no
// screen in its environment. The app goes to the person's own systemd
// (which knows their screen) and outlives the popup.
func appCommand(exe string, args ...string) *exec.Cmd {
	for _, run := range []string{"/usr/bin/systemd-run", "/bin/systemd-run"} {
		if _, err := os.Stat(run); err == nil {
			return exec.Command(run, append([]string{"--user", "--quiet", "--collect", "--", exe}, args...)...)
		}
	}
	return exec.Command(exe, args...)
}
