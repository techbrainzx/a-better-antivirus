package session

import (
	"reflect"
	"testing"
)

func TestPolkitAdmins(t *testing.T) {
	ubuntu := `polkit.addAdminRule(function(action, subject) {
    return ["unix-group:sudo", "unix-group:admin"];
});`
	fedora := "polkit.addAdminRule(function(action, subject) {\n return [\"unix-group:wheel\"];\n});"
	suse := "polkit.addAdminRule(function(action, subject) {\n return [\"unix-user:0\"];\n});"
	for _, c := range []struct {
		js   string
		want map[string]bool
		ok   bool
	}{
		{ubuntu, map[string]bool{"sudo": true, "admin": true}, true},
		{fedora, map[string]bool{"wheel": true}, true},
		{suse, map[string]bool{}, true},
		{"polkit.addRule(function(a, s) { return polkit.Result.YES; });", nil, false},
	} {
		got, ok := ruleAdmins(c.js)
		if ok != c.ok || (c.ok && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("%.40q: %v %v", c.js, got, ok)
		}
	}
	got, ok := confAdmins("[Configuration]\nAdminIdentities=unix-group:sudo;unix-group:admin\n")
	if !ok || !got["sudo"] || !got["admin"] || len(got) != 2 {
		t.Errorf("conf: %v %v", got, ok)
	}
}

func TestWithoutDisplay(t *testing.T) {
	got := withoutDisplay([]string{"DISPLAY=:99", "WAYLAND_DISPLAY=/tmp/evil", "XAUTHORITY=/x", "XDG_SESSION_TYPE=x11", "XDG_CURRENT_DESKTOP=GNOME"})
	if !reflect.DeepEqual(got, []string{"XDG_CURRENT_DESKTOP=GNOME"}) {
		t.Errorf("got %q", got)
	}
}
