package service

import (
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// passwdSeen is the list of accounts as homeLinks last read it (its size
// and time), so it's read again only when it changes.
var passwdSeen struct {
	size int64
	mod  time.Time
}

// homeLinks looks which folders above the people's homes are links (on
// Fedora Silverblue, Kinoite, Bazzite /home is one, to /var/home), for
// paths.Plain: a file in Downloads may be named either way, and is in
// Downloads both ways. As the service starts, then each minute only if
// /etc/passwd changed (an account added or its home moved): never per
// event.
func (s *server) homeLinks() {
	st, err := os.Stat("/etc/passwd")
	if err != nil {
		return
	}
	if st.Size() == passwdSeen.size && st.ModTime().Equal(passwdSeen.mod) {
		return
	}
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return
	}
	passwdSeen.size, passwdSeen.mod = st.Size(), st.ModTime()
	links := paths.RootLinksOf(paths.HomeRoots(string(b)))
	paths.SetRootLinks(links)
	for _, l := range links {
		s.log.Printf("people's homes: %s is a link to %s; both names are one folder", l.Link, l.Target)
	}
}
