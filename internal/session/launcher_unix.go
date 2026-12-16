//go:build linux || darwin

package session

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// AppPerson is someone at a graphical desktop of this machine, whom the
// service can open the desktop app for (docs/app-unix.md).
type AppPerson struct {
	UID   uint32
	Name  string
	Home  string
	Admin bool     // an administrator (the app gets the full view without asking)
	Env   []string // their display's variables (Linux)
	// Verified: root vouches for the screen in Env (Linux: logind's session
	// controller answers it; macOS: the console session, always). Only then
	// does an administrator get the full view without a password.
	Verified bool
	Why      string // why not, when not
	// Context is the SELinux context of their desktop session ("" without
	// SELinux): the app runs in it, not in the service's.
	Context string
}

// AppLaunch is the app the service started for one person. Close it.
type AppLaunch struct {
	UID  uint32
	PID  int
	cmd  *exec.Cmd
	stop func()

	mu    sync.Mutex
	ended bool
	code  uint32
	done  chan struct{}
}

func newLaunch(uid uint32, cmd *exec.Cmd, stop func()) *AppLaunch {
	l := &AppLaunch{UID: uid, cmd: cmd, stop: stop, done: make(chan struct{})}
	if cmd.Process != nil {
		l.PID = cmd.Process.Pid
	}
	go func() {
		err := cmd.Wait()
		code := uint32(0)
		if err != nil {
			code = 1
			if ee, ok := err.(*exec.ExitError); ok {
				if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Exited() {
					code = uint32(ws.ExitStatus())
				}
			}
		}
		l.mu.Lock()
		l.ended, l.code = true, code
		l.mu.Unlock()
		close(l.done)
	}()
	return l
}

// Exited reports whether the app has ended, and its exit code if so.
func (l *AppLaunch) Exited() (bool, uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ended, l.code
}

// Terminate ends the app (one that never showed its window).
func (l *AppLaunch) Terminate() {
	if l.stop != nil {
		l.stop()
	} else if l.cmd.Process != nil {
		l.cmd.Process.Kill()
	}
}

// Close lets go of it (the app keeps running).
func (l *AppLaunch) Close() {}

// windowless reports whether a copy of the app started with args (its
// arguments after the program) is one without a window: the menu bar or
// panel icon (--tray), a notification (macOS: --notify, which stays while
// its notification is shown) or the administrator prompt (macOS: --admin).
// They run the same program as the app, but aren't the app being open.
func windowless(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "--tray", "--notify", "-notify", "--admin":
		return true
	}
	return false
}

// systemd opens the ticket as standard input at launch. Limit the lifetime
// of its on-disk copy even if the app remains open for a long time.
func expireLaunchInput(path string) *time.Timer {
	return time.AfterFunc(time.Minute, func() { os.Remove(path) })
}
