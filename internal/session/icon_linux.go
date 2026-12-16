package session

import (
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DesktopLogins are the people at a graphical desktop of this machine now
// and when each signed in (their first active session): who gets ABA's
// icon (docs/tray.md). Cheaper than AppPeople: only logind is asked.
func DesktopLogins() (map[uint32]time.Time, error) {
	ss, err := loginSessions()
	if err != nil {
		return nil, err
	}
	out := map[uint32]time.Time{}
	for _, s := range ss {
		if !s.graphical() || s.UID == 0 {
			continue
		}
		if at, ok := out[s.UID]; !ok || (!s.Since.IsZero() && s.Since.Before(at)) {
			out[s.UID] = s.Since
		}
	}
	return out, nil
}

// iconUnit is the icon's unit for a person: one at a time.
func iconUnit(uid uint32) string { return fmt.Sprintf("aba-tray-%d", uid) }

// LaunchIcon starts ABA's icon (exe --tray) as p, on their desktop's
// session bus, as a system unit of its own (like the app and the popups:
// not a child of the service). One that runs already is left as it is.
// The run says how the icon ended, from its unit: one that ends well is
// unloaded, one that doesn't stays "failed" with its exit code (so no
// --collect).
func LaunchIcon(p AppPerson, exe string) (*IconRun, error) {
	run := systemdRun()
	if run == "" {
		return nil, errors.New("systemd-run isn't here")
	}
	if !filepath.IsAbs(exe) {
		return nil, fmt.Errorf("app path must be absolute: %s", exe)
	}
	u, err := user.LookupId(strconv.Itoa(int(p.UID)))
	if err != nil {
		return nil, err
	}
	unit := iconUnit(p.UID) + ".service"
	watch := &IconRun{ended: func() (bool, int) { return iconUnitEnded(unit) }}
	if ended, _ := iconUnitEnded(unit); !ended {
		return watch, nil
	}
	exec.Command("systemctl", "reset-failed", unit).Run() // (a failed one keeps its name)
	rt := filepath.Join("/run/user", u.Uid)
	cmd := []string{run, "--quiet", "--no-ask-password", "--unit=" + unit,
		"--uid=" + u.Uid, "--gid=" + u.Gid,
		"--setenv=XDG_RUNTIME_DIR=" + rt,
		"--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=" + filepath.Join(rt, "bus"),
		"--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv=HOME=" + u.HomeDir,
		"--working-directory=" + u.HomeDir,
		"-p", "Type=exec", "-p", "StandardInput=null", "-p", "StandardOutput=null", "-p", "StandardError=journal",
	}
	// Its display (what the app it opens needs) without the screen's
	// vouching: the icon never holds a ticket.
	for _, kv := range p.Env {
		if !strings.HasPrefix(kv, DisplayPIDEnv+"=") {
			cmd = append(cmd, "--setenv="+kv)
		}
	}
	if p.Context != "" {
		cmd = append(cmd, "-p", "SELinuxContext="+p.Context)
	}
	cmd = append(cmd, "--", exe, "--tray")
	out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return watch, nil
}

// iconUnitEnded reads the icon's unit: running (or starting), or ended
// and how. A unit that's gone ended well (or was never there).
func iconUnitEnded(unit string) (bool, int) {
	out, err := exec.Command("systemctl", "show", "-p", "ActiveState", "-p", "ExecMainCode", "-p", "ExecMainStatus", unit).Output()
	if err != nil {
		return false, 0 // can't tell: taken as running
	}
	return unitEnded(string(out))
}

// unitEnded: what `systemctl show -p ActiveState -p ExecMainCode -p
// ExecMainStatus` says about the icon's unit.
func unitEnded(show string) (bool, int) {
	v := map[string]string{}
	for _, ln := range strings.Split(show, "\n") {
		if k, val, ok := strings.Cut(strings.TrimSpace(ln), "="); ok {
			v[k] = val
		}
	}
	switch v["ActiveState"] {
	case "active", "activating", "deactivating", "reloading", "refreshing":
		return false, 0
	case "failed":
		if v["ExecMainCode"] != "1" { // CLD_EXITED; else killed or dumped by a signal
			return true, -1
		}
		code, err := strconv.Atoi(v["ExecMainStatus"])
		if err != nil {
			return true, -1
		}
		return true, code
	}
	return true, 0
}

// IconPerson is whom DesktopLogins' uid names, for LaunchIcon: their
// desktop's variables (the app the icon opens needs them).
func IconPerson(uid uint32) (AppPerson, error) {
	ps, err := AppPeople()
	if err != nil {
		return AppPerson{}, err
	}
	for _, p := range ps {
		if p.UID == uid {
			return p, nil
		}
	}
	return AppPerson{}, errors.New("not at a desktop now")
}
