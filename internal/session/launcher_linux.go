package session

// The desktop app on Linux: opened by the service (root) on a catch, in
// each active graphical session, as its person, never with the service's
// rights. Like the popups it's a system unit of its own (systemd-run
// --uid): not a child of the service (its control group is the one
// isolation lets through), and its input (the app's ticket) comes from a
// root-only file that systemd opens for it, never a command line.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/vulnix0x4/a-better-antivirus/internal/loginscreen"
	"golang.org/x/sys/unix"
)

// loginSession is what logind says about one session.
type loginSession struct {
	ID      string
	UID     uint32
	Type    string // x11, wayland, tty, mir, unspecified
	Class   string // user, greeter, lock-screen, background
	Active  bool
	Remote  bool
	Display string
	Leader  uint32
	Since   time.Time // when it was signed in to
}

// graphical: someone at this machine's screen, signed in.
func (s loginSession) graphical() bool {
	return s.Active && !s.Remote && s.Class == "user" && (s.Type == "x11" || s.Type == "wayland")
}

func loginSessions() ([]loginSession, error) {
	conn, err := loginscreen.SystemBus(nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var list []struct {
		ID   string
		UID  uint32
		User string
		Seat string
		Path dbus.ObjectPath
	}
	if err := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1").Call("org.freedesktop.login1.Manager.ListSessions", 0).Store(&list); err != nil {
		return nil, err
	}
	var out []loginSession
	for _, e := range list {
		obj := conn.Object("org.freedesktop.login1", e.Path)
		get := func(name string) any {
			v, err := obj.GetProperty("org.freedesktop.login1.Session." + name)
			if err != nil {
				return nil
			}
			return v.Value()
		}
		s := loginSession{ID: e.ID, UID: e.UID}
		s.Type, _ = get("Type").(string)
		s.Class, _ = get("Class").(string)
		s.Active, _ = get("Active").(bool)
		s.Remote, _ = get("Remote").(bool)
		s.Display, _ = get("Display").(string)
		s.Leader, _ = get("Leader").(uint32)
		if us, ok := get("Timestamp").(uint64); ok && us > 0 {
			s.Since = time.UnixMicro(int64(us))
		}
		out = append(out, s)
	}
	return out, nil
}

// AppPeople lists the people at a graphical desktop now (one each, the
// first of their active sessions).
func AppPeople() ([]AppPerson, error) {
	ss, err := loginSessions()
	if err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	var out []AppPerson
	for _, s := range ss {
		if !s.graphical() || s.UID == 0 || seen[s.UID] {
			continue
		}
		seen[s.UID] = true
		u, err := user.LookupId(strconv.Itoa(int(s.UID)))
		if err != nil {
			continue
		}
		p := AppPerson{UID: s.UID, Name: u.Username, Home: u.HomeDir, Admin: isAdmin(u)}
		mine := displayEnv(u, s)
		if scr, err := trustedScreen(s, s.UID, envOf(mine, "XAUTHORITY")); err == nil {
			// The screen root vouches for, and only the person's
			// desktop's own words for the rest (theme, data folders).
			p.Env = append(withoutDisplay(mine), scr.env...)
			p.Env = append(p.Env, DisplayPIDEnv+"="+strconv.Itoa(scr.pid))
			p.Verified = true
		} else {
			// Their own word for it: good enough for the locked view (it
			// needs an administrator's password), never for a ticket.
			p.Env = mine
			p.Why = err.Error()
		}
		p.Context = sessionContext(s.Leader, s.UID)
		out = append(out, p)
	}
	return out, nil
}

// isAdmin: the person is one of polkit's administrators here (whose own
// password its prompts take), as polkit's rules say (adminGroups).
func isAdmin(u *user.User) bool {
	admins := adminGroups()
	if len(admins) == 0 {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range gids {
		if g, err := user.LookupGroupId(gid); err == nil && admins[g.Name] {
			return true
		}
	}
	return false
}

// displayVars are what the app needs of the person's desktop environment
// to find their screen (nothing else of it is passed on).
var displayVars = []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION", "XDG_DATA_DIRS"}

var envValueRe = regexp.MustCompile(`^[A-Za-z0-9_.:/@+=,-]{1,512}$`)

// displayEnv: from their own systemd (GNOME and KDE tell it where the
// screen is), else from logind and the Wayland socket in their run folder.
func displayEnv(u *user.User, s loginSession) []string {
	have := map[string]string{}
	if out, err := exec.Command("systemctl", "--user", "--machine="+u.Username+"@", "show-environment").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				continue
			}
			for _, want := range displayVars {
				if k == want && envValueRe.MatchString(v) {
					have[k] = v
				}
			}
		}
	}
	rt := filepath.Join("/run/user", u.Uid)
	if have["WAYLAND_DISPLAY"] == "" && have["DISPLAY"] == "" {
		// (systemd 262, Fedora 45: asked from a service, `systemctl
		// --machine` fails: "Bad message".)
		if s.Type == "wayland" {
			if w := waylandSocket(rt, s.UID); w != "" {
				have["WAYLAND_DISPLAY"] = w // Plasma's is wayland-1
			}
		}
		if s.Display != "" && envValueRe.MatchString(s.Display) {
			have["DISPLAY"] = s.Display
		}
		if have["DISPLAY"] == "" && s.Type == "wayland" {
			// The desktop's Xwayland, as its own command line says
			// (what X programs on it are given).
			if d, xa := xwaylandOf(s.UID, rt); d != "" {
				have["DISPLAY"] = d
				if xa != "" {
					have["XAUTHORITY"] = xa
				}
			}
		}
		if have["XAUTHORITY"] == "" {
			for _, x := range []string{filepath.Join(rt, "gdm", "Xauthority"), filepath.Join(u.HomeDir, ".Xauthority")} {
				if _, err := os.Lstat(x); err == nil {
					have["XAUTHORITY"] = x
					break
				}
			}
		}
		if have["XDG_SESSION_TYPE"] == "" {
			have["XDG_SESSION_TYPE"] = s.Type
		}
	}
	var env []string
	for _, k := range displayVars {
		if v := have[k]; v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func envOf(env []string, k string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, k+"="); ok {
			return v
		}
	}
	return ""
}

// withoutDisplay drops what says which screen (DISPLAY, WAYLAND_DISPLAY,
// XAUTHORITY, the session's type).
func withoutDisplay(env []string) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func ownSocket(p string, uid uint32) bool {
	var st unix.Stat_t
	return unix.Lstat(p, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK && st.Uid == uid
}

var contextRe = regexp.MustCompile(`^[A-Za-z0-9_]+:[A-Za-z0-9_]+:[A-Za-z0-9_]+(:[A-Za-z0-9_.,:-]+)?$`)

// sessionContext is the SELinux context the person's session runs in, when
// SELinux is on ("" otherwise). The session's leader is often the login
// manager's helper (plasmalogin-helper, sddm-helper, gdm-session-worker): a
// root process in the login manager's own domain (xdm_t), which nothing of
// the person's runs in, and a unit started in it can't even run ABA's app.
// The person's own context is then their first program the helper started
// (startplasma-wayland, gdm-wayland-session…).
func sessionContext(leader, uid uint32) string {
	if leader == 0 {
		return ""
	}
	if b, err := os.ReadFile("/sys/fs/selinux/enforce"); err != nil || strings.TrimSpace(string(b)) != "1" {
		return ""
	}
	pid := leader
	if lu, ok := procOwner(leader); !ok || lu != uid {
		pid = 0
		if ents, err := os.ReadDir("/proc"); err == nil {
			var ps []procBrief
			for _, e := range ents {
				n, err := strconv.Atoi(e.Name())
				if err != nil || n <= 0 {
					continue
				}
				if pp, start := parentAndStart(n); pp == int(leader) {
					if u, ok := procOwner(uint32(n)); ok {
						ps = append(ps, procBrief{pid: uint32(n), ppid: uint32(pp), uid: u, start: start})
					}
				}
			}
			pid = personsFirst(leader, uid, ps)
		}
		if pid == 0 {
			return ""
		}
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/attr/current", pid))
	if err != nil {
		return ""
	}
	c := strings.TrimRight(string(b), "\x00\n")
	if !contextRe.MatchString(c) {
		return ""
	}
	return c
}

// waylandSocket is the person's Wayland display in rt (wayland-0, or
// Plasma's wayland-1…): the lowest-numbered socket of theirs.
func waylandSocket(rt string, uid uint32) string {
	for n := 0; n < 10; n++ {
		w := "wayland-" + strconv.Itoa(n)
		if ownSocket(filepath.Join(rt, w), uid) {
			return w
		}
	}
	return ""
}

// xwaylandOf finds the Xwayland the person's desktop runs (theirs, from
// /usr/bin) and says which display it is and its cookie file.
func xwaylandOf(uid uint32, rt string) (display, xauth string) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return "", ""
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if u, ok := procOwner(uint32(pid)); !ok || u != uid {
			continue
		}
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil || filepath.Base(exe) != "Xwayland" || !strings.HasPrefix(exe, "/usr/") {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			continue
		}
		if d, xa := xwaylandArgs(strings.Split(strings.TrimRight(string(b), "\x00"), "\x00"), rt); d != "" {
			return d, xa
		}
	}
	return "", ""
}

var xDisplayRe = regexp.MustCompile(`^:[0-9]{1,3}$`)

// xwaylandArgs reads Xwayland's command line: its display (":0") and the
// -auth file, which counts only inside the person's run folder (rt).
func xwaylandArgs(args []string, rt string) (display, xauth string) {
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case display == "" && xDisplayRe.MatchString(a):
			display = a
		case a == "-auth" && i+1 < len(args):
			p := filepath.Clean(args[i+1])
			if strings.HasPrefix(p, rt+"/") && envValueRe.MatchString(p) {
				xauth = p
			}
			i++
		}
	}
	return display, xauth
}

// procBrief is what sessionContext knows of a process.
type procBrief struct {
	pid, ppid, uid uint32
	start          uint64
}

// personsFirst is the oldest of leader's children that runs as uid (0: none).
func personsFirst(leader, uid uint32, ps []procBrief) uint32 {
	var best procBrief
	for _, p := range ps {
		if p.ppid != leader || p.uid != uid {
			continue
		}
		if best.pid == 0 || p.start < best.start || p.start == best.start && p.pid < best.pid {
			best = p
		}
	}
	return best.pid
}

// procOwner is pid's real uid.
func procOwner(pid uint32) (uint32, bool) {
	var st unix.Stat_t
	if unix.Stat(fmt.Sprintf("/proc/%d", pid), &st) != nil {
		return 0, false
	}
	return st.Uid, true
}

// parentAndStart: pid's parent and start time (clock ticks after boot).
func parentAndStart(pid int) (int, uint64) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, 0
	}
	pp, _ := strconv.Atoi(f[1])
	st, _ := strconv.ParseUint(f[19], 10, 64)
	return pp, st
}

// LaunchAppFor starts exe with args as p, on their screen, with input on its
// standard input.
func LaunchAppFor(p AppPerson, exe string, input []byte, args ...string) (*AppLaunch, error) {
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
	in, err := inputFile(input)
	if err != nil {
		return nil, err
	}
	expiry := expireLaunchInput(in)
	unit := fmt.Sprintf("aba-app-%d-%d", p.UID, time.Now().UnixNano())
	rt := filepath.Join("/run/user", u.Uid)
	cmd := []string{run, "--quiet", "--collect", "--no-ask-password", "--wait", "--unit=" + unit,
		"--uid=" + u.Uid, "--gid=" + u.Gid,
		"--setenv=XDG_RUNTIME_DIR=" + rt,
		"--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=" + filepath.Join(rt, "bus"),
		"--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--working-directory=" + u.HomeDir,
		"-p", "Type=exec", "-p", "StandardInput=file:" + in, "-p", "StandardOutput=null", "-p", "StandardError=journal",
	}
	for _, kv := range p.Env {
		cmd = append(cmd, "--setenv="+kv)
	}
	if lang := os.Getenv("LANG"); lang != "" {
		cmd = append(cmd, "--setenv=LANG="+lang)
	}
	if p.Context != "" {
		cmd = append(cmd, "-p", "SELinuxContext="+p.Context)
	}
	cmd = append(cmd, "--", exe)
	cmd = append(cmd, args...)
	c := exec.Command(cmd[0], cmd[1:]...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Start(); err != nil {
		expiry.Stop()
		os.Remove(in)
		return nil, err
	}
	stop := func() { exec.Command("systemctl", "stop", unit+".service").Run() }
	return newLaunch(p.UID, c, stop), nil
}

// AppRunning reports whether the person with uid has a copy of the program
// exe running with a window (not its icon: windowless).
func AppRunning(uid uint32, exe string) bool {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil || strings.TrimSuffix(p, " (deleted)") != exe {
			continue
		}
		var st unix.Stat_t
		if unix.Stat(fmt.Sprintf("/proc/%d", pid), &st) != nil || st.Uid != uid {
			continue
		}
		cl, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		args := strings.Split(strings.TrimRight(string(cl), "\x00"), "\x00")
		if len(args) > 0 {
			args = args[1:]
		}
		if !windowless(args) {
			return true
		}
	}
	return false
}
