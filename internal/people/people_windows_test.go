package people

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// An account's folders, read from its own settings, are where Windows says
// they are when it asks itself.
func TestLookupMatchesKnownFolders(t *testing.T) {
	me, err := self()
	if err != nil {
		t.Fatal(err)
	}
	u, err := lookup(me.SID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, got, want string }{
		{"profile", u.Profile, me.Profile}, {"desktop", u.Desktop, me.Desktop}, {"documents", u.Documents, me.Documents},
		{"downloads", u.Downloads, me.Downloads}, {"local appdata", u.LocalAppData, me.LocalAppData}, {"appdata", u.RoamingAppData, me.RoamingAppData},
	} {
		if !strings.EqualFold(filepath.Clean(c.got), filepath.Clean(c.want)) {
			t.Errorf("%s: %q, Windows says %q", c.what, c.got, c.want)
		}
	}
	if !strings.EqualFold(u.Name, me.Name) {
		t.Errorf("name %q, want %q", u.Name, me.Name)
	}
	if got := ownerOfPath(filepath.Join(me.Profile, "Desktop", "x.txt")); !strings.EqualFold(got, me.SID) {
		t.Errorf("owner of a file in my profile: %q, want %q", got, me.SID)
	}
	if got := ownerOfPath(`C:\Windows\System32\x.dll`); got != "" {
		t.Errorf("owner of a system file: %q", got)
	}
	if !Exists(me.SID) || Exists("S-1-5-21-1-2-3-999999") {
		t.Error("Exists")
	}
}

// The session's account is someone's (or nobody's, in session 0), and
// current() is that person.
func TestSessionAccount(t *testing.T) {
	var sess uint32
	windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess)
	got := SessionAccount()
	t.Logf("session %d: %q", sess, got)
	if sess == 0 && got != "" {
		t.Fatalf("session 0 has an account: %q", got)
	}
	u, err := current()
	if err != nil {
		t.Fatal(err)
	}
	if got != "" && !strings.EqualFold(u.SID, got) {
		t.Fatalf("current() = %s, the session's account is %s", u.SID, got)
	}
}
