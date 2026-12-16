//go:build linux || darwin

package session

import "testing"

// The menu bar icon, a notification and the password prompt run the app's
// program too, but the app isn't open: a catch must still open it.
func TestWindowlessCopiesAreNotTheApp(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"--alert", "20261209-061528-130a", "--from-service"}, false},
		{[]string{"--elevate"}, false},
		{[]string{"--tray"}, true},
		{[]string{"--notify"}, true},
		{[]string{"--admin", "grant"}, true},
	} {
		if got := windowless(c.args); got != c.want {
			t.Errorf("windowless(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}
