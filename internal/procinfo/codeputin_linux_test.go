package procinfo

import (
	"os"
	"testing"
)

// An app installed in your folders brings its own libraries: only a
// library from outside its own folder counts as put in.
func TestCodePutInSparesTheAppsOwnFolder(t *testing.T) {
	for _, c := range []struct {
		p, image string
		in       bool
	}{
		{"/home/a/firefox/libxul.so", "/home/a/firefox/firefox", true},
		{"/home/a/firefox/gmp/libclear.so", "/home/a/firefox/firefox", true},
		{"/home/a/.cache/x/evil.so", "/home/a/firefox/firefox", false},
		{"/home/a/firefox-evil/x.so", "/home/a/firefox/firefox", false},
		{"/x.so", "/firefox", false},
	} {
		if got := inAppFolder(c.p, c.image); got != c.in {
			t.Errorf("inAppFolder(%q, %q) = %v", c.p, c.image, got)
		}
	}
	// A program run from the system's folders has nothing put in it.
	img, err := ImagePath(uint32(os.Getpid()))
	if err != nil {
		t.Skip(err)
	}
	if d, found := CodePutIn(uint32(os.Getpid()), img); found {
		t.Errorf("this test's own program: %s", d)
	}
}
