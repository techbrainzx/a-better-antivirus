package cli

import (
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// Setup's guard (re-check 4, item 6): once setup has stopped ABA's service,
// ABA must come back however setup ends: a failed step, Ctrl-C, a kill. A
// deferred start covers the first two; nothing in a killed process runs.
// So setup starts a small helper of its own, in its own process group (a
// Ctrl-C at the terminal doesn't reach it), with the read end of a pipe
// whose write end only setup holds. When setup ends, however it ends, the
// system closes that end; the helper then starts the service if it is
// installed and stopped, and ends. A setup that ended well left it running:
// nothing to do.

// setupGuardIn keeps setup's end of the guard's pipe open for as long as
// setup runs (never closed by hand: the system closes it at exit).
var setupGuardIn *os.File

// startSetupGuard starts the guard (once). A variable for the tests.
var startSetupGuard = func() {
	if setupGuardIn != nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "setup-guard")
	cmd.Stdin = r
	detach(cmd)
	if cmd.Start() != nil {
		r.Close()
		w.Close()
		return
	}
	r.Close()
	setupGuardIn = w
	go cmd.Wait()
}

// startIfStopped starts ABA's service if it is installed and stopped: what
// the guard does when setup ends, and setup's own deferred start.
func startIfStopped(status func() (svcctl.State, error), start func() error) bool {
	if st, err := status(); err != nil || st != svcctl.Stopped {
		return false
	}
	return start() == nil
}

// What the guard looks at and starts, and how long it lets setup's own
// last start go first (variables for the tests).
var (
	guardStatus = svcctl.Status
	guardStart  = svcctl.Start
	guardPause  = time.Second
)

func setupGuardCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "setup-guard",
		Short:  "Start ABA again when setup ends (setup's own helper)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			io.Copy(io.Discard, cmd.InOrStdin()) // (until setup ends: the pipe closes)
			time.Sleep(guardPause)               // (setup's own last start, if any, first)
			startIfStopped(guardStatus, guardStart)
			return nil
		},
	}
}
