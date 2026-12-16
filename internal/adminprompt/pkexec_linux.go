package adminprompt

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Command is pkexec with args, as it can show its password window here.
//
// polkit shows one only to a program it can put down to someone's desktop:
// one in their login session, or under their own systemd (it then takes
// their desktop session). A program the service started as a system unit
// of its own (the app's window on a catch, the popup, the icon) is
// neither, and on KDE pkexec ends at once with no window ("no
// authentication agent"; final Linux run, line 4). There pkexec runs
// through the person's own systemd (systemd-run --user, as the icon opens
// the app), waited for, with this program's own input and output (--pipe:
// what it prints comes back here, to this program alone) and its exit
// code.
func Command(pk string, args ...string) *exec.Cmd {
	if run := systemdRun(); run != "" && !underPerson(readCgroup(), os.Getuid()) {
		return exec.Command(run, append([]string{"--user", "--quiet", "--collect", "--wait", "--pipe", "--", pk}, args...)...)
	}
	return exec.Command(pk, args...)
}

func systemdRun() string {
	for _, run := range []string{"/usr/bin/systemd-run", "/bin/systemd-run"} {
		if _, err := os.Stat(run); err == nil {
			return run
		}
	}
	return ""
}

func readCgroup() string {
	b, _ := os.ReadFile("/proc/self/cgroup")
	return string(b)
}

// underPerson: the cgroup text (/proc/self/cgroup) puts this program in
// uid's own part of the system, user-<uid>.slice: their login session or
// their own systemd. Unreadable or anywhere else: no.
func underPerson(cgroup string, uid int) bool {
	slice := "/user.slice/user-" + strconv.Itoa(uid) + ".slice/"
	for _, l := range strings.Split(cgroup, "\n") {
		// "0::/user.slice/…" (cgroup v2), "1:name=systemd:/user.slice/…" (v1)
		if f := strings.SplitN(l, ":", 3); len(f) == 3 && strings.HasPrefix(f[2], slice) {
			return true
		}
	}
	return false
}
