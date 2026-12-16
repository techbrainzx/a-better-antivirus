package procinfo

import (
	"slices"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	cases := []struct {
		in, want []string
	}{
		{[]string{"dscl", ".", "-authonly", "alice", "hunter2"}, []string{"dscl", ".", "-authonly", "alice", Hidden}},
		{[]string{"/usr/bin/dscl", "/Local/Default", "authonly", "alice", "p w"}, []string{"/usr/bin/dscl", "/Local/Default", "authonly", "alice", Hidden}},
		{[]string{"dscl", "-u", "alice", "-P", "hunter2", ".", "-read", "/Users/alice"}, []string{"dscl", "-u", "alice", "-P", Hidden, ".", "-read", "/Users/alice"}},
		{[]string{"security", "unlock-keychain", "-p", "hunter2", "/Users/a/Library/Keychains/login.keychain-db"},
			[]string{"security", "unlock-keychain", "-p", Hidden, "/Users/a/Library/Keychains/login.keychain-db"}},
		{[]string{"security", "add-generic-password", "-a", "me", "-s", "x", "-w", "tok"}, []string{"security", "add-generic-password", "-a", "me", "-s", "x", "-w", Hidden}},
		{[]string{"security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"}, nil}, // nothing to hide
		{[]string{"sh", "-c", "dscl . authonly 'alice' 'hunter 2'"}, []string{"sh", "-c", "dscl . authonly 'alice' " + Hidden}},
		{[]string{"sh", "-c", `dscl /Local/Default -authonly "alice" "hunter2" && echo ok`}, []string{"sh", "-c", `dscl /Local/Default -authonly "alice" ` + Hidden + ` && echo ok`}},
		{[]string{"sh", "-c", "echo 'hunter2' | sudo -S rm -rf /x"}, []string{"sh", "-c", "echo " + Hidden + " | sudo -S rm -rf /x"}},
		{[]string{"bash", "-c", "security unlock-keychain -p hunter2 login.keychain; ls"}, []string{"bash", "-c", "security unlock-keychain -p " + Hidden + " login.keychain; ls"}},
		{[]string{"dscl", ".", "-passwd", "/Users/alice", "hunter1", "hunter2"}, []string{"dscl", ".", "-passwd", "/Users/alice", Hidden, Hidden}},
		{[]string{"dscl", ".", "-passwd", "/Users/alice", "hunter2"}, []string{"dscl", ".", "-passwd", "/Users/alice", Hidden}},
		{[]string{"sh", "-c", "dscl . -passwd /Users/alice 'hunter 1' hunter2 && echo ok"}, []string{"sh", "-c", "dscl . -passwd /Users/alice " + Hidden + " " + Hidden + " && echo ok"}},
		{[]string{"security", "set-keychain-password", "-o", "hunter1", "-p", "hunter2", "login.keychain"},
			[]string{"security", "set-keychain-password", "-o", Hidden, "-p", Hidden, "login.keychain"}},
		{[]string{"sysadminctl", "-resetPasswordFor", "bob", "-newPassword", "hunter2", "-adminUser", "alice", "-adminPassword", "hunter3"},
			[]string{"sysadminctl", "-resetPasswordFor", "bob", "-newPassword", Hidden, "-adminUser", "alice", "-adminPassword", Hidden}},
		{[]string{"sysadminctl", "-addUser", "bob", "-password", "-"}, nil}, // "-": it asks
		{[]string{"ls", "-la"}, nil},
		{[]string{"osascript", "-e", `display dialog "x" default answer "" with hidden answer`}, nil},
	}
	for _, c := range cases {
		got := RedactSecrets(c.in)
		want := c.want
		if want == nil {
			want = c.in
		}
		if !slices.Equal(got, want) {
			t.Errorf("RedactSecrets(%q) = %q, want %q", c.in, got, want)
		}
		for _, a := range got {
			if strings.Contains(a, "hunter") {
				t.Errorf("%q still has the password", got)
			}
		}
	}
	// The caller's slice is left as it was.
	in := []string{"dscl", ".", "-authonly", "alice", "hunter2"}
	RedactSecrets(in)
	if in[4] != "hunter2" {
		t.Error("RedactSecrets changed its argument")
	}
}
