package netrec

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

// While asked, the record tells each name looked up and each TCP
// connection made, with the name the address was looked up as (by the
// program itself, or by any); never a UDP send, and nothing while nobody
// asks.
func TestContacts(t *testing.T) {
	var mu sync.Mutex
	var got []Contact
	SetOnContact(func(c Contact) { mu.Lock(); got = append(got, c); mu.Unlock() })
	defer SetOnContact(nil)
	defer WatchContacts(false)
	r := New()
	at := time.Now()
	r.Started(30, 20, at, "python3")
	r.Started(40, 20, at, "other")
	tg := netip.MustParseAddr("149.154.167.220")

	r.Resolved(at, 30, "api.telegram.org", []netip.Addr{tg})
	r.Send(at, 30, netip.AddrPortFrom(tg, 443), 0, true, false)
	if len(got) != 0 {
		t.Fatalf("told while nobody asked: %+v", got)
	}
	WatchContacts(true)
	r.Resolved(at, 30, "api.telegram.org", []netip.Addr{tg})
	r.Send(at, 30, netip.AddrPortFrom(tg, 443), 0, true, false)
	r.Send(at, 40, netip.AddrPortFrom(tg, 443), 0, true, false)
	r.Send(at, 30, netip.MustParseAddrPort("203.0.113.9:4444"), 0, true, false)
	r.Send(at, 30, netip.MustParseAddrPort("203.0.113.9:4444"), 100, false, true)  // UDP
	r.Send(at, 30, netip.MustParseAddrPort("203.0.113.9:4444"), 100, false, false) // data, not a connection
	want := []Contact{
		{PID: 30, Name: "api.telegram.org", Lookup: true, Own: true},
		{PID: 30, Name: "api.telegram.org", Addr: netip.AddrPortFrom(tg, 443), Own: true},
		{PID: 40, Name: "api.telegram.org", Addr: netip.AddrPortFrom(tg, 443)},
		{PID: 30, Addr: netip.MustParseAddrPort("203.0.113.9:4444")},
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		g := got[i]
		g.At = time.Time{}
		if g != w {
			t.Errorf("%d: got %+v, want %+v", i, g, w)
		}
	}
}
