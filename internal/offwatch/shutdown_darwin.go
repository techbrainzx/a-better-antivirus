package offwatch

import (
	"context"
	"os"
	"os/exec"
	"time"
)

// lastShutdown is when macOS was last shut down before boot: the service
// isn't told as the Mac goes down (unlike Windows and Linux), but macOS
// keeps a record of each shutdown, which `last reboot` prints (-y: with
// the year). Zero when it can't be read.
func lastShutdown(boot time.Time) time.Time {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/last", "-y", "-n", "40", "reboot")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		return time.Time{}
	}
	return shutdownIn(string(out), boot, time.Local)
}
