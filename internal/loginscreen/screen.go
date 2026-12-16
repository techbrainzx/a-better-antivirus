// Package loginscreen says whether a display connection leads to a person's
// own screen on Linux: the screen of their local, active, unlocked login
// session, as the login manager (logind) records it. The service uses it to
// pick the screen it opens the app on.
package loginscreen

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"
)

// Session is what the rule needs of a logind session.
type Session struct {
	ID      string          // logind's id ("2", "c1")
	Path    dbus.ObjectPath // its object on the system bus
	Type    string          // "wayland", "x11", ...
	Display string          // X11: ":0"
	// Controller is the process logind records as the session's controller
	// (0: none, or it couldn't be found). Recorded says logind recorded one
	// at all: with none (a compositor that takes the screen through seatd
	// instead of logind) nothing names the screen.
	Controller int
	Recorded   bool
}

// Peer is who answers a display connection, as the kernel says
// (SO_PEERCRED), and the address it answers on.
type Peer struct {
	PID    int
	UID    uint32
	Socket string // "/run/user/1000/wayland-0", "@/tmp/.X11-unix/X0"
}

// Procs is what the rule needs to know of processes.
type Procs interface {
	Parent(pid int) int    // 0: unknown
	Cgroup(pid int) string // its control group ("": unknown)
}

var (
	waylandSock = regexp.MustCompile(`^/run/user/([0-9]+)/wayland-[0-9]{1,3}$`)
	x11Sock     = regexp.MustCompile(`^@?/tmp/\.X11-unix/X([0-9]{1,3})$`)
	x11Display  = regexp.MustCompile(`^:([0-9]{1,3})(\.[0-9]+)?$`)
)

// DisplaySocket says what kind of display server's address name is
// ("wayland" in uid's run folder, or "x11" with its display number); ok is
// false for anything else.
func DisplaySocket(name string, uid uint32) (kind string, display int, ok bool) {
	if m := waylandSock.FindStringSubmatch(name); m != nil {
		return "wayland", 0, m[1] == strconv.FormatUint(uint64(uid), 10)
	}
	if m := x11Sock.FindStringSubmatch(name); m != nil {
		n, _ := strconv.Atoi(m[1])
		return "x11", n, true
	}
	return "", 0, false
}

// DisplayNumber is an X display's number (":0" → 0); ok false if it isn't a
// local one.
func DisplayNumber(display string) (int, bool) {
	m := x11Display.FindStringSubmatch(display)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n, true
}

// ControllerOrWrapper: pid is the session's controller, or the process that
// started it and stays in the same unit with it (a wrapper that listens for
// it). Never the person's service manager, which starts their desktop's
// units but lives in a unit of its own.
func ControllerOrWrapper(pid, controller int, procs Procs) bool {
	if pid <= 0 || controller <= 0 {
		return false
	}
	if pid == controller {
		return true
	}
	if procs.Parent(controller) != pid {
		return false
	}
	cg := procs.Cgroup(controller)
	return cg != "" && cg == procs.Cgroup(pid)
}

// Answers: the display server at the other end of a connection (p) is
// session s's screen, for its user uid.
func Answers(s Session, uid uint32, p Peer, procs Procs) bool {
	kind, n, ok := DisplaySocket(p.Socket, uid)
	if !ok || p.PID <= 0 {
		return false
	}
	switch s.Type {
	case "wayland":
		// Or its X socket, for a program on XWayland (GDK_BACKEND=x11, a
		// common workaround): KWin, Mutter and wlroots compositors make that
		// socket themselves and hand it to Xwayland, so the session's
		// controller answers it too. Root's X server is no part of it.
		if kind == "x11" {
			return p.UID == uid && ControllerOrWrapper(p.PID, s.Controller, procs)
		}
	case "x11":
		if kind != "x11" {
			return false
		}
		if s.Display == "" {
			// No display named: GDM's own Xorg (GNOME on Xorg), which logind
			// records as the controller but with no Display. Only that
			// controller vouches for it, as on Wayland; root's X server
			// needs the display logind names, and there is none here.
			return p.UID == uid && ControllerOrWrapper(p.PID, s.Controller, procs)
		}
	default:
		return false
	}
	if p.UID == uid && ControllerOrWrapper(p.PID, s.Controller, procs) {
		return true
	}
	if s.Type == "x11" && p.UID == 0 {
		named, ok := DisplayNumber(s.Display)
		return ok && named == n
	}
	return false
}

// Window is what an app found of one of its own display connections.
type Window struct {
	Peer Peer
	// AppSession is the app's own logind session ("": none, as on KDE
	// Plasma 6 or when the service opened it); PeerSession the display
	// server's. PeerHoldsCard: the server holds a display card.
	AppSession, PeerSession dbus.ObjectPath
	PeerHoldsCard           bool
}

// OnScreen: an app's display connection w puts its window on session s's
// screen, and the app isn't part of another session (an ssh login's).
func OnScreen(s Session, uid uint32, w Window, procs Procs) bool {
	if w.AppSession != "" && w.AppSession != s.Path {
		return false
	}
	if Answers(s, uid, w.Peer, procs) {
		return true
	}
	// No controller recorded (the compositor took the screen through seatd):
	// nothing names the screen, so as before 2026-12-14, the app is in that
	// very session, and so is the compositor, holding a display card.
	kind, _, ok := DisplaySocket(w.Peer.Socket, uid)
	return !s.Recorded && s.Type == "wayland" && ok && kind == "wayland" &&
		w.AppSession == s.Path && w.PeerSession == s.Path && w.Peer.UID == uid && w.PeerHoldsCard
}

// Usable: a logind session's properties say it's local (not remote), on a
// seat, active, not locked, a user's, and graphical (Wayland, or X11 on a
// local display or on none named). An X11 session with no display named
// (GNOME on Xorg: GDM records none) is only a candidate: Answers accepts
// nothing for it but the session's recorded controller.
func Usable(props map[string]dbus.Variant) bool {
	if props["Active"].Value() != true || props["State"].Value() != "active" ||
		props["LockedHint"].Value() != false || props["Remote"].Value() != false {
		return false
	}
	// Remote and headless sessions may have a graphical type with no seat.
	var seat struct {
		Name string
		Path dbus.ObjectPath
	}
	if props["Seat"].Value() == nil || props["Seat"].Store(&seat) != nil || seat.Name == "" || !seat.Path.IsValid() || seat.Path == "/" {
		return false
	}
	switch props["Class"].Value() {
	case "user", "user-early":
	default:
		return false
	}
	switch props["Type"].Value() {
	case "wayland":
		return true
	case "x11":
		d, ok := props["Display"].Value().(string)
		return ok && (d == "" || strings.HasPrefix(d, ":"))
	}
	return false
}
