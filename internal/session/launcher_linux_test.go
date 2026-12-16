package session

import "testing"

// Fedora KDE: the session's leader is plasmalogin-helper (root, xdm_t); the
// person's context is that of startplasma-wayland, its first child of theirs
// (a unit started in xdm_t can't run the app: the icon never showed).
func TestPersonsFirstSkipsTheLoginHelper(t *testing.T) {
	ps := []procBrief{
		{pid: 1500, ppid: 1445, uid: 0, start: 90},     // a helper of its own, root
		{pid: 1564, ppid: 1445, uid: 1000, start: 100}, // startplasma-wayland
		{pid: 1600, ppid: 1445, uid: 1000, start: 150},
		{pid: 1400, ppid: 1389, uid: 1000, start: 10}, // someone else's child
	}
	if got := personsFirst(1445, 1000, ps); got != 1564 {
		t.Fatalf("got %d, want 1564 (startplasma-wayland)", got)
	}
	if got := personsFirst(1445, 1001, ps); got != 0 {
		t.Fatalf("nobody of uid 1001: got %d", got)
	}
}

// Plasma's Xwayland (kwin starts it): the display and the cookie in the
// person's run folder; a cookie elsewhere doesn't count.
func TestXwaylandArgs(t *testing.T) {
	d, xa := xwaylandArgs([]string{"/usr/bin/Xwayland", ":0", "-auth", "/run/user/1000/xauth_qcGiXE", "-listenfd", "8", "-displayfd", "105", "-rootless"}, "/run/user/1000")
	if d != ":0" || xa != "/run/user/1000/xauth_qcGiXE" {
		t.Fatalf("plasma: %q %q", d, xa)
	}
	d, xa = xwaylandArgs([]string{"/usr/bin/Xwayland", ":1", "-rootless", "-noreset", "-auth", "/run/user/1000/.mutter-Xwaylandauth.ABC123"}, "/run/user/1000")
	if d != ":1" || xa != "/run/user/1000/.mutter-Xwaylandauth.ABC123" {
		t.Fatalf("gnome: %q %q", d, xa)
	}
	if _, xa = xwaylandArgs([]string{"/usr/bin/Xwayland", ":0", "-auth", "/run/user/1000/../1001/x"}, "/run/user/1000"); xa != "" {
		t.Fatalf("someone else's cookie: %q", xa)
	}
}
