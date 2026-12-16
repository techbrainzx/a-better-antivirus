package netrec

import (
	"net/netip"
	"testing"
	"time"
)

func TestCountersKeepReceivesApart(t *testing.T) {
	r := New()
	t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return t0.Add(time.Minute) }
	r.Began(t0.Add(-time.Hour), nil)
	r.Started(100, 4, t0, `C:\Program Files\App\app.exe`)
	r.Started(101, 100, t0.Add(time.Second), `C:\Program Files\App\helper.exe`)
	web := netip.MustParseAddrPort("203.0.113.5:443")
	other := netip.MustParseAddrPort("198.51.100.7:443")
	r.Resolved(t0, 100, "example.com", []netip.Addr{web.Addr()})
	r.Send(t0.Add(2*time.Second), 100, web, 0, true, false)
	r.Send(t0.Add(3*time.Second), 100, web, 1200, false, false)
	r.Recv(t0.Add(3*time.Second), 100, web, 50000, false)
	r.Recv(t0.Add(4*time.Second), 100, other, 700, false)
	r.Recv(t0.Add(4*time.Second), 100, netip.MustParseAddrPort("127.0.0.1:53"), 70, true)

	got := map[netip.AddrPort]Counter{}
	for _, c := range r.Counters() {
		got[c.Remote] = c
	}
	if c := got[web]; c.Sent != 1200 || c.Recv != 50000 || c.Name != "example.com" || c.Image != `C:\Program Files\App\app.exe` || !c.Start.Equal(t0) {
		t.Errorf("web: %+v", c)
	}
	if c := got[other]; c.Sent != 0 || c.Recv != 700 {
		t.Errorf("other: %+v", c)
	}
	if len(got) != 2 {
		t.Errorf("counters %v", got)
	}
	// What the background check reads: the sends alone, as before.
	q := r.Query(Query{Members: []Member{{PID: 100, Start: t0}}, From: t0, To: t0.Add(time.Hour)})
	if len(q.Sends) != 1 || q.Sends[0].Remote != web || q.Sends[0].Bytes != 1200 {
		t.Errorf("the background check's sends changed: %+v", q.Sends)
	}
	b := r.StartedSince(t0)
	if len(b) != 1 || b[0].PID != 101 || b[0].ParentImage != `C:\Program Files\App\app.exe` {
		t.Errorf("started %+v", b)
	}
}
