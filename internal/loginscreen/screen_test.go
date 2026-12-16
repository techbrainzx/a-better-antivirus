package loginscreen

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

type fakeProcs map[int]struct {
	parent int
	cgroup string
}

func (f fakeProcs) Parent(pid int) int    { return f[pid].parent }
func (f fakeProcs) Cgroup(pid int) string { return f[pid].cgroup }

const (
	uid     = 1000
	unit    = "/user.slice/user-1000.slice/user@1000.service/"
	wl0     = "/run/user/1000/wayland-0"
	x0      = "@/tmp/.X11-unix/X0"
	desk    = dbus.ObjectPath("/org/freedesktop/login1/session/_32")
	sshPath = dbus.ObjectPath("/org/freedesktop/login1/session/_35")
)

// A desktop as logind and the kernel describe it.
var procs = fakeProcs{
	// KDE Plasma 6: the wrapper listens, kwin_wayland is the controller.
	190: {1, unit + "session.slice/plasma-kwin_wayland.service"},
	200: {190, unit + "session.slice/plasma-kwin_wayland.service"},
	// GNOME 46+: gnome-shell, started by the person's service manager.
	99:  {1, unit + "init.scope"},
	300: {99, unit + "session.slice/org.gnome.Shell@wayland.service"},
	// A relay among the desktop's units, one in an app's scope.
	500: {99, unit + "session.slice/relay.service"},
	510: {99, unit + "app.slice/app-konsole-1.scope"},
	// LightDM's Xorg, root's.
	700: {650, "/system.slice/lightdm.service"},
	// GDM's rootless Xorg in the session.
	800: {790, "/user.slice/user-1000.slice/session-2.scope"},
}

func TestAnswersThePersonsScreen(t *testing.T) {
	kde := Session{ID: "2", Path: desk, Type: "wayland", Controller: 200, Recorded: true}
	gnome := Session{ID: "2", Path: desk, Type: "wayland", Controller: 300, Recorded: true}
	lightdm := Session{ID: "c1", Path: desk, Type: "x11", Display: ":0"}
	gdmX := Session{ID: "2", Path: desk, Type: "x11", Display: ":1", Controller: 800, Recorded: true}

	for name, c := range map[string]struct {
		s Session
		p Peer
	}{
		"KDE Plasma 6 (the wrapper listens)":               {kde, Peer{190, uid, wl0}},
		"KDE, KWin itself":                                 {kde, Peer{200, uid, wl0}},
		"GNOME Shell":                                      {gnome, Peer{300, uid, "/run/user/1000/wayland-1"}},
		"Xfce/Cinnamon/MATE under LightDM (root's Xorg)":   {lightdm, Peer{700, 0, x0}},
		"root's Xorg, on its file socket":                  {lightdm, Peer{700, 0, "/tmp/.X11-unix/X0"}},
		"GNOME on X11 (GDM's rootless Xorg)":               {gdmX, Peer{800, uid, "@/tmp/.X11-unix/X1"}},
		"an app on XWayland (KDE: the X socket KWin made)": {kde, Peer{200, uid, x0}},
		"an app on XWayland (GNOME Shell's X socket)":      {gnome, Peer{300, uid, "/tmp/.X11-unix/X0"}},
	} {
		if !Answers(c.s, uid, c.p, procs) {
			t.Errorf("refused %s", name)
		}
	}

	for name, c := range map[string]struct {
		s Session
		p Peer
	}{
		"a relay among the desktop's units":                {kde, Peer{500, uid, wl0}},
		"a relay or nested compositor an app started":      {kde, Peer{510, uid, "/run/user/1000/wayland-1"}},
		"the service manager (a socket unit) on GNOME":     {gnome, Peer{99, uid, wl0}},
		"another user's compositor":                        {kde, Peer{200, 1001, wl0}},
		"another user's run folder":                        {kde, Peer{200, uid, "/run/user/1001/wayland-0"}},
		"a socket outside the run folder":                  {kde, Peer{200, uid, "/tmp/wayland-0"}},
		"an X server of the person's own under LightDM":    {lightdm, Peer{510, uid, "@/tmp/.X11-unix/X5"}},
		"root's X server on another display":               {lightdm, Peer{700, 0, "@/tmp/.X11-unix/X1"}},
		"root on a Wayland socket":                         {kde, Peer{700, 0, wl0}},
		"no one known answering (another PID namespace)":   {kde, Peer{0, uid, wl0}},
		"a session that isn't graphical":                   {Session{Type: "tty", Controller: 200, Recorded: true}, Peer{200, uid, wl0}},
		"a controller logind names that couldn't be found": {Session{Type: "wayland", Recorded: true}, Peer{200, uid, wl0}},
	} {
		if Answers(c.s, uid, c.p, procs) {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestOnScreen(t *testing.T) {
	kde := Session{ID: "2", Path: desk, Type: "wayland", Controller: 200, Recorded: true}
	kwin := Peer{190, uid, wl0}
	if !OnScreen(kde, uid, Window{Peer: kwin}, procs) {
		t.Fatal("an app with no session of its own (Plasma 6, or opened by the service) refused")
	}
	if !OnScreen(kde, uid, Window{Peer: kwin, AppSession: desk}, procs) {
		t.Fatal("an app in the desktop's own session refused")
	}
	if OnScreen(kde, uid, Window{Peer: kwin, AppSession: sshPath}, procs) {
		t.Error("accepted an app started in an ssh login with the display copied")
	}

	// sway or another compositor that takes the screen through seatd: logind
	// records no controller. As before: the app in the session, and the
	// compositor too, with a display card.
	seatd := Session{ID: "3", Path: desk, Type: "wayland"}
	sway := Window{Peer: Peer{900, uid, wl0}, AppSession: desk, PeerSession: desk, PeerHoldsCard: true}
	if !OnScreen(seatd, uid, sway, procs) {
		t.Fatal("a seatd desktop that opened before refused")
	}
	for name, w := range map[string]Window{
		"the app outside the session":        {Peer: sway.Peer, PeerSession: desk, PeerHoldsCard: true},
		"the compositor outside the session": {Peer: sway.Peer, AppSession: desk, PeerHoldsCard: true},
		"a nested compositor (no card)":      {Peer: sway.Peer, AppSession: desk, PeerSession: desk},
		"another user's compositor":          {Peer: Peer{900, 1001, wl0}, AppSession: desk, PeerSession: desk, PeerHoldsCard: true},
	} {
		if OnScreen(seatd, uid, w, procs) {
			t.Errorf("seatd: accepted %s", name)
		}
	}
	recorded := seatd
	recorded.Recorded = true
	if OnScreen(recorded, uid, sway, procs) {
		t.Error("fell back although logind names a controller")
	}
}

func props(over map[string]any) map[string]dbus.Variant {
	p := map[string]dbus.Variant{}
	for k, v := range map[string]any{
		"Active": true, "Remote": false, "LockedHint": false, "Class": "user", "Type": "wayland", "State": "active", "Display": "",
		"Seat": []any{"seat0", dbus.ObjectPath("/org/freedesktop/login1/seat/seat0")},
	} {
		p[k] = dbus.MakeVariant(v)
	}
	for k, v := range over {
		p[k] = dbus.MakeVariant(v)
	}
	return p
}

func TestUsable(t *testing.T) {
	if !Usable(props(nil)) || !Usable(props(map[string]any{"Type": "x11", "Display": ":0"})) {
		t.Fatal("local Wayland or X11 session refused")
	}
	for _, field := range []string{"Active", "Remote", "State", "Class", "Type", "LockedHint", "Seat"} {
		p := props(nil)
		delete(p, field)
		if Usable(p) {
			t.Errorf("accepted missing %s", field)
		}
	}
	for k, v := range map[string]any{"Active": false, "Remote": true, "LockedHint": true, "State": "closing", "Class": "greeter", "Type": "tty", "Seat": []any{"", dbus.ObjectPath("/")}} {
		if Usable(props(map[string]any{k: v})) {
			t.Errorf("accepted %s=%v", k, v)
		}
	}
	if Usable(props(map[string]any{"State": "online"})) {
		t.Error("accepted a session that isn't in front (online)")
	}
	if Usable(props(map[string]any{"Type": "x11", "Display": "host:0"})) {
		t.Error("accepted an X display elsewhere")
	}
}

func TestDisplaySocket(t *testing.T) {
	for _, c := range []struct {
		name string
		kind string
		n    int
		ok   bool
	}{
		{"/run/user/1000/wayland-0", "wayland", 0, true},
		{"/run/user/1000/wayland-1", "wayland", 0, true},
		{"/run/user/1001/wayland-0", "wayland", 0, false},
		{"/run/user/1000/wayland-0.lock", "", 0, false},
		{"/tmp/wayland-0", "", 0, false},
		{"@/tmp/.X11-unix/X0", "x11", 0, true},
		{"/tmp/.X11-unix/X12", "x11", 12, true},
		{"/tmp/.X11-unix/X0x", "", 0, false},
	} {
		kind, n, ok := DisplaySocket(c.name, 1000)
		if ok != c.ok || (ok && (kind != c.kind || n != c.n)) {
			t.Errorf("%s: %s %d %v", c.name, kind, n, ok)
		}
	}
}

// GNOME on Xorg (Ubuntu 24.04, GDM), as the Linux test computer recorded it on
// 2026-12-14: TYPE=x11, logind's Display "", CONTROLLER=:1.51, which the bus
// daemon names as pid 1330, the person's own /usr/lib/xorg/Xorg (vt2,
// -displayfd 3); the service reached it as DISPLAY=:0. Before the fix Usable
// turned the session down for its empty Display.
func TestGNOMEOnXorg(t *testing.T) {
	if !Usable(props(map[string]any{"Type": "x11", "Display": ""})) {
		t.Fatal("GNOME on Xorg (no display named) isn't a candidate")
	}
	gnomeX := Session{ID: "2", Path: desk, Type: "x11", Display: "", Controller: 1330, Recorded: true}
	for _, sock := range []string{"@/tmp/.X11-unix/X0", "/tmp/.X11-unix/X0"} {
		if !Answers(gnomeX, uid, Peer{1330, uid, sock}, procs) {
			t.Errorf("GDM's Xorg (the controller) refused on %s", sock)
		}
	}

	notRecorded := gnomeX
	notRecorded.Controller, notRecorded.Recorded = 0, false
	notFound := gnomeX
	notFound.Controller = 0
	for name, c := range map[string]struct {
		s Session
		p Peer
	}{
		// Tester's check b: the app on a private X server of the person's.
		"a hidden Xvfb of the person's":            {gnomeX, Peer{510, uid, "@/tmp/.X11-unix/X5"}},
		"a hidden Xvfb on the screen's own number": {gnomeX, Peer{510, uid, "@/tmp/.X11-unix/X0"}},
		"a relay among the desktop's units":        {gnomeX, Peer{500, uid, "@/tmp/.X11-unix/X0"}},
		// Never the root-Xorg (LightDM) branch: with no display named,
		// root's X server is no one's screen here.
		"root's X server on :0":                            {gnomeX, Peer{700, 0, "@/tmp/.X11-unix/X0"}},
		"root's X server on another display":               {gnomeX, Peer{700, 0, "@/tmp/.X11-unix/X1"}},
		"the controller under another user":                {gnomeX, Peer{1330, 1001, "@/tmp/.X11-unix/X0"}},
		"the controller on a Wayland socket":               {gnomeX, Peer{1330, uid, wl0}},
		"no controller recorded":                           {notRecorded, Peer{1330, uid, "@/tmp/.X11-unix/X0"}},
		"no controller recorded, root's X server":          {notRecorded, Peer{700, 0, "@/tmp/.X11-unix/X0"}},
		"a controller logind names that couldn't be found": {notFound, Peer{1330, uid, "@/tmp/.X11-unix/X0"}},
		"no one known answering (another PID namespace)":   {gnomeX, Peer{0, uid, "@/tmp/.X11-unix/X0"}},
	} {
		if Answers(c.s, uid, c.p, procs) {
			t.Errorf("accepted %s", name)
		}
		if OnScreen(c.s, uid, Window{Peer: c.p, AppSession: desk, PeerSession: desk, PeerHoldsCard: true}, procs) {
			t.Errorf("on screen: %s", name)
		}
	}

	// An ssh login (remote, no seat) or a session closing or lingering
	// after a logout is still no candidate with no display named.
	for name, p := range map[string]map[string]any{
		"remote (ssh)":       {"Remote": true},
		"no seat":            {"Seat": []any{"", dbus.ObjectPath("/")}},
		"closing, lingering": {"Active": false, "State": "closing"},
		"in the background":  {"Active": false, "State": "online"},
		"locked":             {"LockedHint": true},
		"a greeter's":        {"Class": "greeter"},
	} {
		over := map[string]any{"Type": "x11", "Display": ""}
		for k, v := range p {
			over[k] = v
		}
		if Usable(props(over)) {
			t.Errorf("an X11 session with no display, %s, is a candidate", name)
		}
	}
	noDisplay := props(map[string]any{"Type": "x11"})
	delete(noDisplay, "Display")
	if Usable(noDisplay) {
		t.Error("accepted an X11 session whose Display property is missing")
	}
}
