package watchdog

import (
	"os"
	"os/exec"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The stop check (package offwatch) is a system timer: root's systemd runs
// `aba stop-check` 6 minutes after the computer starts and every minute,
// so it may read the service state.
const stopCheckUnit = "file-access-monitor-stopcheck"

const systemUnits = "/etc/systemd/system"

func stopCheckService() string { return filepath.Join(systemUnits, stopCheckUnit+".service") }
func stopCheckTimer() string   { return filepath.Join(systemUnits, stopCheckUnit+".timer") }
func stopCheckWants() string {
	return filepath.Join(systemUnits, "timers.target.wants", stopCheckUnit+".timer")
}

func stopCheckServiceText() string {
	return `[Unit]
Description=File Access Monitor service health check
ConditionPathExists=` + paths.InstalledService() + `

[Service]
Type=oneshot
ExecStart=` + paths.InstalledService() + ` stop-check
`
}

func stopCheckTimerText() string {
	return `[Unit]
Description=File Access Monitor stop check (every minute)

[Timer]
OnBootSec=6min
OnUnitActiveSec=1min
AccuracySec=15s

[Install]
WantedBy=timers.target
`
}

func installStopCheck() error {
	if err := os.MkdirAll(filepath.Dir(stopCheckWants()), 0o755); err != nil {
		return err
	}
	for _, f := range []struct{ path, text string }{{stopCheckService(), stopCheckServiceText()}, {stopCheckTimer(), stopCheckTimerText()}} {
		if err := writeIfChanged(f.path, []byte(f.text), 0o644); err != nil {
			return err
		}
	}
	if t, err := os.Readlink(stopCheckWants()); err != nil || t != stopCheckTimer() {
		os.Remove(stopCheckWants())
		if err := os.Symlink(stopCheckTimer(), stopCheckWants()); err != nil {
			return err
		}
	}
	exec.Command("systemctl", "daemon-reload").Run()
	exec.Command("systemctl", "start", stopCheckUnit+".timer").Run()
	return nil
}

func removeStopCheck() error {
	exec.Command("systemctl", "stop", stopCheckUnit+".timer", stopCheckUnit+".service").Run()
	var first error
	for _, p := range []string{stopCheckWants(), stopCheckTimer(), stopCheckService()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && first == nil {
			first = err
		}
	}
	exec.Command("systemctl", "daemon-reload").Run()
	return first
}

func stopCheckStatus() (bool, string) {
	for _, p := range []string{stopCheckService(), stopCheckTimer(), stopCheckWants()} {
		if _, err := os.Lstat(p); err != nil {
			return false, "missing " + p
		}
	}
	return true, ""
}

func stopCheckCurrent() bool {
	for _, f := range []struct{ path, text string }{{stopCheckService(), stopCheckServiceText()}, {stopCheckTimer(), stopCheckTimerText()}} {
		if b, err := os.ReadFile(f.path); err != nil || string(b) != f.text {
			return false
		}
	}
	return true
}

// stopCheckThere: its files are there (the cheap look: watchdog.Quick;
// stopCheckStatus looks no further here).
func stopCheckThere() bool {
	ok, _ := stopCheckStatus()
	return ok
}
