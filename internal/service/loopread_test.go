package service

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
)

func loopFast(t *testing.T) (*fakeFast, *fastWatch, func() []fastOpen) {
	k := &fakeFast{}
	var mu sync.Mutex
	var got []fastOpen
	f, _ := newFast(k, func(o fastOpen) { mu.Lock(); got = append(got, o); mu.Unlock() })
	f.toNT = func(p string) string {
		if strings.HasPrefix(strings.ToLower(p), `c:\`) {
			return `\Device\HarddiskVolume3` + p[2:]
		}
		return ""
	}
	f.loop.Store(&loopback.Hosts{Names: map[string]bool{"localhost": true, "pc-1": true},
		IPs: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.20"): true}, Shares: map[string]string{"c$": `C:\`, "users": `C:\Users`}})
	f.sync(true, []string{strings.ToLower(fastDir)})
	t.Cleanup(f.stop)
	return k, f, func() []fastOpen { mu.Lock(); defer mu.Unlock(); return append([]fastOpen(nil), got...) }
}

// A program reading a real store's file through this PC's own share
// (\\localhost\C$\…, its own name or address, any share covering it) is
// handed to the guard as that program reading the file itself, with the
// share it went through; a network path to another computer isn't, nor the
// file server's own open (System) or ABA's.
func TestFastWatchHearsReadsThroughThePCsOwnShare(t *testing.T) {
	k, f, got := loopFast(t)
	const rest = `\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data`
	k.send(fastCreate(2001, 1, `\Device\Mup\localhost\C$`+rest))
	k.send(fastCreate(2002, 1, `\Device\Mup\PC-1\users`+strings.TrimPrefix(rest, `\Users`)))
	k.send(fastCreate(2003, 1, `\Device\Mup\;LanmanRedirector\;Z:000000000001a2b3\192.168.1.20\C$`+rest))
	k.send(fastCreate(2004, 1, `\Device\Mup\fileserver\C$`+rest))       // another computer
	k.send(fastCreate(2005, 2, `\Device\Mup\localhost\C$`+rest+`-new`)) // made new: not a read
	k.send(fastCreate(4, 1, `\Device\Mup\localhost\C$`+rest))           // (never the kernel's)
	k.send(fastCreate(777, 1, `\Device\Mup\localhost\C$`+rest))         // (nor ABA's)
	waitFor(t, "three reads", func() bool { return len(got()) == 3 })
	time.Sleep(20 * time.Millisecond)
	g := got()
	if len(g) != 3 {
		t.Fatalf("handed %+v", g)
	}
	for i, pid := range []uint32{2001, 2002, 2003} {
		if g[i].pid != pid || !strings.EqualFold(g[i].nt, fastDir+`\Login Data`) || g[i].via == "" {
			t.Errorf("read %d: %+v", i, g[i])
		}
	}
	if g[1].via != `\\PC-1\users` {
		t.Errorf("via %q", g[1].via)
	}
	_ = f
}

// The bait path asks who opened a file through this PC's own share when
// the file server (System) did: every program that did in the window is
// named (two are both named, never one picked by time); one long before
// isn't; a report that comes a moment late is waited for; with the fast
// watch off, nobody (it can't be told).
func TestLoopOpenersNameEveryAsker(t *testing.T) {
	k, f, _ := loopFast(t)
	const bait = `C:\Users\bob\Documents\passwords.txt`
	at := time.Unix(1000, 0)
	early := fastCreate(3001, 1, `\Device\Mup\localhost\C$\Users\bob\Documents\passwords.txt`)
	early.at = at.Add(-loopBefore - time.Second)
	k.send(early)
	if pids, _ := f.loopOpeners(bait, at, 0); len(pids) != 0 {
		t.Errorf("an open long before named: %v", pids)
	}
	for _, pid := range []uint32{3002, 3003} {
		e := fastCreate(pid, 1, `\Device\Mup\127.0.0.1\Users\bob\Documents\passwords.txt`)
		e.at = at.Add(-50 * time.Millisecond)
		k.send(e)
	}
	pids, via := f.loopOpeners(strings.ToUpper(bait), at, 0)
	if len(pids) != 2 || pids[0] != 3002 || pids[1] != 3003 || via != `\\127.0.0.1\Users` {
		t.Errorf("named %v via %q", pids, via)
	}
	if pids, _ := f.loopOpeners(`C:\Users\bob\Documents\other.txt`, at, 0); len(pids) != 0 {
		t.Errorf("another file named %v", pids)
	}
	late := `C:\Users\bob\Documents\late.txt`
	go func() {
		time.Sleep(60 * time.Millisecond)
		e := fastCreate(3004, 1, `\Device\Mup\localhost\C$\Users\bob\Documents\late.txt`)
		e.at = at
		k.send(e)
	}()
	if pids, _ := f.loopOpeners(late, at, time.Second); len(pids) != 1 || pids[0] != 3004 {
		t.Errorf("a report a moment late: %v", pids)
	}
	f.stop()
	if pids, _ := f.loopOpeners(bait, at, 0); len(pids) != 0 {
		t.Errorf("the fast watch off, yet named %v", pids)
	}
}
