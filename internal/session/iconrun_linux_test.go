package session

import "testing"

func TestUnitEnded(t *testing.T) {
	for _, c := range []struct {
		show  string
		ended bool
		code  int
	}{
		{"ActiveState=active\nExecMainCode=0\nExecMainStatus=0\n", false, 0},
		{"ActiveState=activating\n", false, 0},
		{"ActiveState=inactive\nExecMainCode=0\nExecMainStatus=0\n", true, 0}, // gone: ended well
		{"ActiveState=failed\nExecMainCode=1\nExecMainStatus=3\n", true, 3},
		{"ActiveState=failed\nExecMainCode=1\nExecMainStatus=1\n", true, 1},
		{"ActiveState=failed\nExecMainCode=2\nExecMainStatus=9\n", true, -1},  // SIGKILL
		{"ActiveState=failed\nExecMainCode=3\nExecMainStatus=11\n", true, -1}, // core dump
	} {
		if ended, code := unitEnded(c.show); ended != c.ended || code != c.code {
			t.Errorf("%q: %v %d, want %v %d", c.show, ended, code, c.ended, c.code)
		}
	}
}
