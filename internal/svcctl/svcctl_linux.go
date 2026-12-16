package svcctl

// The service on Linux is a systemd unit. It keeps the neutral name the
// Windows service has ("File Access Monitor"), for the same reason: no need
// to tell a stealer listing services what this is.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

const (
	// Unit is the systemd unit's name.
	Unit     = "file-access-monitor.service"
	unitFile = "/etc/systemd/system/" + Unit
)

var errNoSystemd = errors.New("this system isn't run by systemd, which ABA's service needs for now")

func systemctl(args ...string) (string, error) {
	bin := ""
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(p); err == nil {
			bin = p
			break
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil || bin == "" {
		return "", errNoSystemd
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0")
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), firstLine(text))
		}
		return text, fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return text, nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// Status reports whether the service is installed and running. It works
// without root.
func Status() (State, error) {
	if _, err := os.Stat(unitFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NotInstalled, nil
		}
		return Unknown, err
	}
	// is-active exits non-zero for anything but "active": the word is what counts.
	out, err := systemctl("is-active", Unit)
	if errors.Is(err, errNoSystemd) {
		return Unknown, err
	}
	switch firstLine(out) {
	case "active", "reloading":
		return Running, nil
	case "activating":
		return Starting, nil
	case "deactivating":
		return Stopping, nil
	case "inactive", "failed":
		return Stopped, nil
	}
	if err != nil {
		return Unknown, err
	}
	return Unknown, fmt.Errorf("unexpected systemd service state %q", out)
}

// unitText is the unit: root, started at boot, restarted if it ever dies.
// Remove any temporary DNS override left by an earlier installation.
// ExecStopPost records how the service exited.
// ($SERVICE_RESULT, given to ExecStopPost: systemd.exec(5); "watchdog" when
// it ended the service for no WATCHDOG=1 in time), so the next run can count
// a restart by systemd's own watchdog as one for a hang (LastEnd; round 7).
// "$$" is systemd's way of writing a "$" for the shell.
//
// It is deliberately not sandboxed with systemd's hardening options: the
// service has to see the real file system (bait files in home folders), every
// process (/proc) and the whole control-group tree, and those options work by
// hiding exactly that.
func unitText(exe string) string {
	return `[Unit]
Description=` + paths.ServiceDisplayName + `
After=local-fs.target

[Service]
Type=notify
NotifyAccess=main
ExecStart="` + exe + `" service run
ExecStopPost=-/bin/sh -c 'if [ -e ` + paths.LegacyDNSFile + ` ]; then rm -f ` + paths.LegacyDNSFile + `; systemctl try-restart systemd-resolved.service; fi'
ExecStopPost=-/bin/sh -c 'echo "$$SERVICE_RESULT" > ` + LastEndFile + `'
WatchdogSec=20
Restart=always
RestartSec=2
TimeoutStartSec=60
TimeoutStopSec=25
UMask=0077
OOMScoreAdjust=-800

[Install]
WantedBy=multi-user.target
`
}

// InstallOrUpdate registers the service to run exe at boot, as root,
// restarting automatically if it ever dies.
func InstallOrUpdate(exe string) error {
	if _, err := systemctl("--version"); err != nil {
		return err
	}
	if err := os.WriteFile(unitFile, []byte(unitText(exe)), 0o644); err != nil {
		return err
	}
	os.Chmod(unitFile, 0o644)
	if _, err := systemctl("daemon-reload"); err != nil {
		return err
	}
	_, err := systemctl("enable", Unit)
	return err
}

// Start starts the service and waits until it's protecting (the unit only
// reports "started" once baits are watched).
func Start() error {
	if st, _ := Status(); st == Running {
		return nil
	}
	if _, err := systemctl("start", Unit); err != nil {
		return fmt.Errorf("%w (see %s, and `journalctl -u %s`)", err, paths.LogFile(), Unit)
	}
	return nil
}

// stop stops the service and waits until it's gone (no service: nothing to do).
func stop() error {
	if st, _ := Status(); st == NotInstalled || st == Stopped {
		return nil
	}
	_, err := systemctl("stop", Unit)
	return err
}

// Delete stops the service and unregisters it (no service: nothing to do).
func Delete() error {
	expectStop(config.StopByABA)
	if _, err := os.Stat(unitFile); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if _, err := systemctl("stop", Unit); err != nil {
		return err
	}
	if _, err := systemctl("disable", Unit); err != nil {
		return err
	}
	if err := os.Remove(unitFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := systemctl("daemon-reload"); err != nil {
		return err
	}
	systemctl("reset-failed", Unit)
	return nil
}

// How each Signal travels to the service: as a Unix signal to its main
// process, which only root can send.
var signals = map[Signal]unix.Signal{Reload: unix.SIGHUP, CheckNow: unix.SIGUSR1, Released: unix.SIGUSR2}

// Send tells the running service something (see Signal).
func Send(sig Signal) error {
	s, ok := signals[sig]
	if !ok {
		return fmt.Errorf("unknown signal %d", sig)
	}
	out, err := systemctl("show", "-p", "MainPID", "--value", Unit)
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(firstLine(out))
	if err != nil || pid <= 1 {
		return errors.New("the service isn't running")
	}
	return unix.Kill(pid, s)
}

// RefreshUnit rewrites the unit when it isn't what this version installs
// (an update replaces the program, not the unit), and has systemd read it
// again. The running service keeps running.
func RefreshUnit(exe string) (bool, error) {
	return refreshUnitAt(unitFile, exe, func() error { _, err := systemctl("daemon-reload"); return err })
}

func refreshUnitAt(file, exe string, reload func() error) (bool, error) {
	want := unitText(exe)
	if b, err := os.ReadFile(file); err == nil && string(b) == want {
		return false, nil
	}
	if err := os.WriteFile(file, []byte(want), 0o644); err != nil {
		return false, err
	}
	return true, reload()
}

// LastEndFile is where the unit notes why the service's last run ended
// (see unitText): under /run, which only root writes and which is emptied
// at every start of the computer.
const LastEndFile = "/run/aba-service-ended"

// LastEnd is why the service's last run ended, as systemd said it ("" not
// known), and when it was noted; the note is taken away, so that it counts
// once.
func LastEnd() (why string, at time.Time) {
	fi, err := os.Lstat(LastEndFile)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64 {
		return "", time.Time{}
	}
	b, err := os.ReadFile(LastEndFile)
	os.Remove(LastEndFile)
	if err != nil {
		return "", time.Time{}
	}
	return strings.TrimSpace(string(b)), fi.ModTime()
}

// Show is one property of the service's unit, as systemd has it (MainPID...).
func Show(prop string) (string, error) {
	out, err := systemctl("show", "-p", prop, "--value", Unit)
	return firstLine(out), err
}

// Restart stops and starts the service, waiting until it's protecting again.
func Restart() error {
	expectStop(config.StopForRestart)
	if _, err := systemctl("restart", Unit); err != nil {
		return fmt.Errorf("%w (see %s, and `journalctl -u %s`)", err, paths.LogFile(), Unit)
	}
	return nil
}

// Name is how the service is listed: its systemd unit.
func Name() string { return Unit }

// Program is the program the unit runs (its ExecStart).
func Program() (string, error) {
	b, err := os.ReadFile(unitFile)
	if err != nil {
		return "", err
	}
	return execStart(string(b))
}

func execStart(unit string) (string, error) {
	for _, l := range strings.Split(unit, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ExecStart="); ok {
			return firstArg(v), nil
		}
	}
	return "", fmt.Errorf("%s has no ExecStart", unitFile)
}

// Enabled reports whether the service starts with the computer.
func Enabled() (bool, error) {
	out, err := systemctl("is-enabled", Unit)
	state := strings.TrimSpace(out)
	switch state {
	case "enabled":
		return err == nil, err
	case "disabled", "masked", "masked-runtime", "enabled-runtime":
		// Runtime-only enablement expires at reboot.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return false, fmt.Errorf("couldn't verify automatic startup (systemd says %q)", state)
}

// startBlocked: systemd won't start the unit again, or won't with the
// computer: its unit file is gone, it's masked, or it's disabled (nothing
// else starts ABA's unit, so "disabled" means not at the next start of the
// computer either).
func startBlocked() error {
	load, err := systemctl("show", "-p", "LoadState", "--value", Unit)
	if err == errNoSystemd {
		return nil
	}
	state, _ := systemctl("is-enabled", Unit)
	return blockedBy(strings.TrimSpace(load), strings.TrimSpace(state))
}

// blockedBy is startBlocked from what systemd says: the unit's LoadState
// and its is-enabled state.
func blockedBy(load, state string) error {
	switch {
	case load == "not-found":
		return fmt.Errorf("its unit file is missing (%s), so systemd can't start it", Unit)
	case state == "masked" || state == "masked-runtime" || load == "masked":
		return fmt.Errorf("its unit is masked in systemd (%s), so systemd won't start it", Unit)
	case state == "disabled":
		return fmt.Errorf("it is disabled in systemd (%s), so it wouldn't start with the computer", Unit)
	}
	return nil
}

// KillHung ends a service that runs but has stopped responding; systemd
// starts it again (the unit's Restart=always). (A service frozen whole
// stops telling systemd it's alive, and systemd's own watchdog ends it
// first: WatchdogSec.) Only the stop check calls it, at most three times an
// hour (offwatch.HangRestarts).
func KillHung() error {
	_, err := systemctl("kill", "--signal=SIGKILL", Unit)
	return err
}
