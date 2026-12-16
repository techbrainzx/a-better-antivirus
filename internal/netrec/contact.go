package netrec

import (
	"net/netip"
	"sync/atomic"
	"time"
)

// Contacts: what the record hears a program do on the network as it
// happens, for the second strike (see the engine's strike.go): a name it
// looked up, a TCP connection it made. Only while someone asks
// (WatchContacts): most of the time nobody does, and the record's work
// stays what it was.

// Contact is a name looked up, or a TCP connection made, by PID.
type Contact struct {
	At  time.Time
	PID uint32
	// Name: the name looked up (Lookup), or for a connection the name its
	// address was looked up as, by the program itself first, else by any
	// program ("" if none: the program went straight to an address).
	Name   string
	Lookup bool
	Addr   netip.AddrPort
	// Own: the program looked the name up itself.
	Own bool
}

var (
	contactOn atomic.Bool
	contactFn atomic.Pointer[func(Contact)]
)

// SetOnContact has fn told of contacts while WatchContacts is on. fn is
// called in the record's own callback: it must be quick.
func SetOnContact(fn func(Contact)) {
	if fn == nil {
		contactFn.Store(nil)
		return
	}
	contactFn.Store(&fn)
}

// WatchContacts switches telling contacts on or off.
func WatchContacts(on bool) { contactOn.Store(on) }

func tellContact(c *Contact) {
	if c == nil {
		return
	}
	if f := contactFn.Load(); f != nil {
		(*f)(*c)
	}
}

// nameOf is the name p looked addr up as last (own), else the name any
// program did. r.mu is held.
func (r *Record) nameOf(p *proc, addr netip.Addr) (name string, own bool) {
	if p != nil {
		if l := p.names[addr]; len(l) > 0 {
			return l[len(l)-1].name, true
		}
	}
	if n, ok := r.names[addr]; ok {
		return n, false
	}
	return r.old[addr], false
}
