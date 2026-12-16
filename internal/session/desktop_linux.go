package session

import (
	"os/user"
	"strconv"
	"strings"
)

type Desktop struct {
	UID  uint32
	Name string
	Env  []string
}

// Desktops lists the people at a graphical desktop with an X display (one
// each). A Wayland desktop without Xwayland has none: its clipboard can't
// be reached from outside its own programs.
func Desktops() ([]Desktop, error) {
	ss, err := loginSessions()
	if err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	var out []Desktop
	for _, s := range ss {
		if !s.graphical() || s.UID == 0 || seen[s.UID] {
			continue
		}
		u, err := user.LookupId(strconv.Itoa(int(s.UID)))
		if err != nil {
			continue
		}
		env := displayEnv(u, s)
		if s.Type == "x11" {
			// The X server root vouches for, when it can.
			if scr, err := trustedScreen(s, s.UID, envOf(env, "XAUTHORITY")); err == nil {
				env = append(withoutDisplay(env), scr.env...)
			}
		}
		display := envOf(env, "DISPLAY")
		if display == "" {
			continue
		}
		seen[s.UID] = true
		d := Desktop{UID: s.UID, Name: u.Username, Env: []string{"DISPLAY=" + display, "XDG_SESSION_TYPE=" + s.Type}}
		if x := envOf(env, "XAUTHORITY"); x != "" {
			d.Env = append(d.Env, "XAUTHORITY="+x)
		}
		if w := envOf(env, "WAYLAND_DISPLAY"); w != "" && s.Type == "wayland" && !strings.Contains(w, "/") {
			// The desktop's own clipboard, where it offers data-control
			// (KDE Plasma, wlroots: Wayland).
			d.Env = append(d.Env, "WAYLAND_DISPLAY="+w, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(int(s.UID)))
		}
		out = append(out, d)
	}
	return out, nil
}

// InSession is the command that runs exe with args for uid's desktop (as
// root: the display is reached with the person's own Xauthority cookie).
func InSession(uid uint32, exe string, args ...string) (string, []string) {
	return exe, args
}
