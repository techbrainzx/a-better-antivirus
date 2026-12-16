package adminprompt

import "testing"

func TestUnderPerson(t *testing.T) {
	for _, c := range []struct {
		cg   string
		want bool
	}{
		{"0::/user.slice/user-1000.slice/session-3.scope\n", true},
		{"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole.scope\n", true},
		{"12:pids:/\n1:name=systemd:/user.slice/user-1000.slice/session-2.scope\n0::/\n", true},
		// The service's own units (the app's window on a catch, the popup).
		{"0::/system.slice/aba-app-1000-1765749000.service\n", false},
		{"0::/system.slice/aba-popup-0a1b2c.service\n", false},
		// Someone else's part, or a look-alike name.
		{"0::/user.slice/user-1001.slice/session-4.scope\n", false},
		{"0::/user.slice/user-10000.slice/session-4.scope\n", false},
		{"", false},
	} {
		if got := underPerson(c.cg, 1000); got != c.want {
			t.Errorf("%q: %v, want %v", c.cg, got, c.want)
		}
	}
}
