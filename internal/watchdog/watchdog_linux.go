package watchdog

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// The check is a systemd user timer for everyone (in /etc/systemd/user, as
// `systemctl --global enable` makes it: only root can change it), running a
// script next to ABA's program folder.
const (
	unitName  = "file-access-monitor-check"
	userUnits = "/etc/systemd/user"
)

func scriptFile() string  { return filepath.Join(filepath.Dir(paths.InstallDir()), unitName) }
func serviceFile() string { return filepath.Join(userUnits, unitName+".service") }
func timerFile() string   { return filepath.Join(userUnits, unitName+".timer") }
func wantsLink() string {
	return filepath.Join(userUnits, "timers.target.wants", unitName+".timer")
}

// script: systemd says whether the service runs (anyone may ask); the
// message is a desktop notification (notify-send, or the same through
// gdbus), and a line in the person's journal either way.
func script() string {
	return "#!/bin/sh\n" + checkScript(`systemctl is-active --quiet `+svcctl.Unit,
		`if command -v notify-send >/dev/null 2>&1; then
	notify-send -u critical -a "A Better Antivirus" "`+Message+`" "$msg"
elif command -v gdbus >/dev/null 2>&1; then
	gdbus call --session --dest org.freedesktop.Notifications --object-path /org/freedesktop/Notifications \
		--method org.freedesktop.Notifications.Notify "A Better Antivirus" 0 dialog-warning "`+Message+`" "$msg" "[]" "{'urgency': <byte 2>}" 0 >/dev/null
fi`, serviceFile())
}

func serviceText() string {
	return `[Unit]
Description=` + Name + ` (tells you when A Better Antivirus isn't running)
ConditionPathExists=` + scriptFile() + `

[Service]
Type=oneshot
ExecStart=` + scriptFile() + `
`
}

func timerText() string {
	return `[Unit]
Description=` + Name + ` (at login and every 2 minutes)
ConditionPathExists=` + scriptFile() + `

[Timer]
OnStartupSec=3min
OnUnitActiveSec=2min

[Install]
WantedBy=timers.target
`
}

func install() (string, error) {
	if err := os.MkdirAll(filepath.Dir(wantsLink()), 0o755); err != nil {
		return "", err
	}
	for _, f := range []struct {
		path string
		text string
		mode os.FileMode
	}{{scriptFile(), script(), 0o755}, {serviceFile(), serviceText(), 0o644}, {timerFile(), timerText(), 0o644}} {
		if err := writeIfChanged(f.path, []byte(f.text), f.mode); err != nil {
			return "", err
		}
	}
	if t, err := os.Readlink(wantsLink()); err != nil || t != timerFile() {
		os.Remove(wantsLink())
		if err := os.Symlink(timerFile(), wantsLink()); err != nil {
			return "", err
		}
	}
	return "systemd checks ABA at login and every 2 minutes, and says if it isn't running", nil
}

func remove() error {
	// Out of every logged-in person's systemd too (it keeps a loaded timer
	// until their next login otherwise): best effort, older systemd has no
	// --machine user@.
	var users []string
	if entries, err := os.ReadDir("/run/user"); err == nil {
		for _, e := range entries {
			if u, err := user.LookupId(e.Name()); err == nil && e.Name() != "0" {
				exec.Command("systemctl", "--user", "--machine="+u.Username+"@", "stop", unitName+".timer", unitName+".service").Run()
				users = append(users, u.Username)
			}
		}
	}
	var first error
	for _, p := range []string{wantsLink(), timerFile(), serviceFile(), scriptFile()} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && first == nil {
			first = err
		}
	}
	for _, name := range users { // forget the files that are gone now
		exec.Command("systemctl", "--user", "--machine="+name+"@", "daemon-reload").Run()
	}
	return first
}

func status() (bool, string) {
	for _, p := range []string{scriptFile(), serviceFile(), timerFile(), wantsLink()} {
		if _, err := os.Lstat(p); err != nil {
			return false, "missing " + p
		}
	}
	return true, "a systemd user timer checks ABA at login and every 2 minutes (" + unitName + ".timer)"
}

func current() bool {
	for _, f := range []struct{ path, text string }{{scriptFile(), script()}, {serviceFile(), serviceText()}, {timerFile(), timerText()}} {
		if b, err := os.ReadFile(f.path); err != nil || string(b) != f.text {
			return false
		}
	}
	return true
}
