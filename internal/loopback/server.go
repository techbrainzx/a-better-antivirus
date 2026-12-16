package loopback

import (
	"sort"
	"strings"
)

// The file server's own opens (Windows: the Server service's list, the one
// "Computer Management > Shared Folders > Open Files" shows). A program that
// reads a file through a share never holds the file itself: the server does,
// for as long as the program keeps its network handle open. A bait read
// that way and caught (its reader frozen) stays open in the server, which
// keeps the bait's instant guard off it; the server's own list says whose
// open it is (the account, and which computer it came from) and lets it be
// closed.

// ServerOpen is one file the file server has open for a client.
type ServerOpen struct {
	ID   uint32
	Path string // the file on this PC
	User string // the account the client signed in to the share as
}

// Session is one client signed in to the file server.
type Session struct {
	Client string // the computer, as the server names it: \\192.168.1.20, \\[::1], \\LAPTOP-7
	User   string
}

// Holder is one open of a file by the file server, and whose it is.
type Holder struct {
	ID   uint32
	User string
	// From are the computers that account is signed in to the share from
	// (other than this PC), as the server names them; Here: it's signed in
	// from this PC (a program here reading through \\localhost\C$).
	From []string
	Here bool
}

// Holders are the file server's opens of file (same: whether two paths
// are one file's name), with whose they are. Only opens of file itself: the
// server's other opens are never among them.
func Holders(file string, opens []ServerOpen, sessions []Session, h *Hosts, same func(a, b string) bool) []Holder {
	var out []Holder
	for _, o := range opens {
		if o.Path == "" || !same(o.Path, file) {
			continue
		}
		hd := Holder{ID: o.ID, User: o.User}
		seen := map[string]bool{}
		for _, s := range sessions {
			if !strings.EqualFold(userPart(s.User), userPart(o.User)) {
				continue
			}
			c := strings.TrimLeft(s.Client, `\`)
			switch {
			case c == "":
			case h != nil && h.local(c):
				hd.Here = true
			case !seen[strings.ToLower(c)]:
				seen[strings.ToLower(c)] = true
				hd.From = append(hd.From, c)
			}
		}
		sort.Strings(hd.From)
		out = append(out, hd)
	}
	return out
}

// userPart is an account name without its domain (DOMAIN\bob, bob@domain).
func userPart(u string) string {
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.IndexByte(u, '@'); i >= 0 {
		u = u[:i]
	}
	return u
}
