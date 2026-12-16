package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Fedora Silverblue, Kinoite, Bazzite: /home is a link to /var/home. A
// script in Downloads is from Downloads whichever name it is given, and
// whichever the account's home has.
func TestDropPlaceThroughAHomeLink(t *testing.T) {
	paths.SetRootLinks([]paths.RootLink{{Link: "/home", Target: "/var/home"}})
	defer paths.SetRootLinks(nil)
	for _, home := range []string{"/var/home/ann", "/home/ann"} {
		u := config.UserInfo{Downloads: home + "/Downloads"}
		for _, p := range []string{"/home/ann/Downloads/x/sync.js", "/var/home/ann/Downloads/x/sync.js"} {
			if got := dropPlace(u, p); got != "downloads" {
				t.Errorf("home %s, script %s: %q, want downloads", home, p, got)
			}
		}
		if got := dropPlace(u, "/home/ann/code/sync.js"); got != "" {
			t.Errorf("home %s: a script in code is %q", home, got)
		}
	}
}
