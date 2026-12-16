package service

import (
	"reflect"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
)

// A bait kept open after a catch: ABA takes it back only from a program it
// froze for that very bait; never from another program, nor one frozen for
// something else, nor the system.
func TestTakeBackOnlyFromWhatABAFrozeForThatBait(t *testing.T) {
	bait, other := `C:\U\Brave\Default\Login Data`, `C:\U\Edge\Default\Login Data`
	st := &config.State{Frozen: []config.FrozenProcess{
		{PID: 100, CreateTime: 1, AlertID: "a-bait"},
		{PID: 200, CreateTime: 2, AlertID: "a-other"},
		{PID: 300, CreateTime: 3, AlertID: "a-bait"}, // (pid 300 was reused since: created at 4 now)
		{PID: 400, CreateTime: 0, AlertID: "a-bait"}, // unknown start isn't a match
	}}
	baitsOf := func(id string) []string {
		return map[string][]string{"a-bait": {other, strings.ToUpper(bait)}, "a-other": {other}}[id]
	}
	same := strings.EqualFold
	var hs []heldBy
	for _, p := range []struct {
		pid uint32
		ct  int64
	}{{100, 1}, {200, 2}, {300, 4}, {400, 0}, {555, 9}, {4, 0}} {
		_, frozen := frozenFor(st, p.pid, p.ct, bait, baitsOf, same)
		hs = append(hs, heldBy{pid: p.pid, frozen: frozen})
	}
	if got := takeBack(hs); !reflect.DeepEqual(got, []uint32{100}) {
		t.Errorf("taken back from %v, want only pid 100", got)
	}
	if id, ok := frozenFor(st, 100, 1, bait, baitsOf, same); !ok || id != "a-bait" {
		t.Errorf("the catch: %q %v", id, ok)
	}
}

// The file server's opens of a bait: every one is closed; all from this PC
// with a catch of that bait folds into the catch (no second alert);
// anything else is an alert that names the account and the computer, never
// "pid 4" or "ABA".
func TestServerOpensOfABait(t *testing.T) {
	here := loopback.Holder{ID: 7, User: "bob", Here: true}
	away := loopback.Holder{ID: 8, User: `WORKGROUP\eve`, From: []string{"192.168.1.77"}}
	for _, c := range []struct {
		what   string
		hs     []loopback.Holder
		caught string
		close  []uint32
		fold   string
		alert  bool
		who    []string
	}{
		{"from this PC, caught", []loopback.Holder{here}, "a1", []uint32{7}, "a1", false, nil},
		{"from this PC, no catch (a reader the guard missed)", []loopback.Holder{here}, "", []uint32{7}, "", true, []string{"the account bob, from this"}},
		{"another computer, while a catch is frozen", []loopback.Holder{here, away}, "a1", []uint32{7, 8}, "", true, []string{"the account WORKGROUP\\eve, from another computer (192.168.1.77)", "the account bob"}},
		{"another computer only", []loopback.Holder{away}, "", []uint32{8}, "", true, []string{"192.168.1.77"}},
		{"nothing in the server's list", nil, "a1", nil, "", false, nil},
	} {
		got := decideShare(c.hs, c.caught)
		if !reflect.DeepEqual(got.close, c.close) || got.fold != c.fold || got.alert != c.alert {
			t.Errorf("%s: %+v", c.what, got)
		}
		for _, w := range c.who {
			if !strings.Contains(got.who, w) {
				t.Errorf("%s: who %q, want %q in it", c.what, got.who, w)
			}
		}
		if got.alert {
			s := shareSummary(got, c.hs, shareCheck{closed: len(got.close), verified: true})
			if strings.Contains(s, "pid") || !strings.Contains(s, "Windows closed") || strings.Contains(s, "is guarded again") || strings.Contains(s, "event log") {
				t.Errorf("%s: %q", c.what, s)
			}
			for _, check := range []shareCheck{{closed: len(got.close)}, {verified: true, closed: len(got.close), newOpen: 1}} {
				if s := shareSummary(got, c.hs, check); !strings.Contains(s, "couldn't confirm") || strings.Contains(s, "Windows closed") {
					t.Errorf("%s: %q", c.what, s)
				}
			}
			if s := shareSummary(got, c.hs, shareCheck{verified: true}); !strings.Contains(s, "no longer lists") {
				t.Errorf("%s: %q", c.what, s)
			}
			s = shareSummary(got, c.hs, shareCheck{closed: len(got.close) - 1, verified: true, stillOpen: 1})
			if !strings.Contains(s, "couldn't close") || strings.Contains(s, "is guarded again") {
				t.Errorf("%s: %q", c.what, s)
			}
		}
	}
}

// Which of a frozen program's file handles is the bait: by identity (any
// name: a hard link, an 8.3 name), or a name through this PC's own share
// that is the bait (a share's identity isn't trusted); a name alone only
// when no identity could be read. The real-Windows test's first run: a
// reader that opened the bait for its data only can't be asked its
// attributes, so the old rule (attributes or nothing) matched nothing.
func TestWhichHandleIsTheBait(t *testing.T) {
	bait, id := `C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data`, "0a0b0c0d0000000100000002"
	local := func(n string) (string, bool) {
		if l, ok := strings.CutPrefix(strings.ToLower(n), `\\localhost\c$\`); ok {
			return `C:\` + l, true
		}
		return "", false
	}
	same := strings.EqualFold
	for _, c := range []struct {
		name, hid  string
		idOK, want bool
	}{
		{bait, id, true, true},
		{`C:\Users\bob\link to it`, id, true, true}, // a hard link: the same file
		{`C:\Users\bob\other.db`, "0a0b0c0d0000000100000003", true, false},
		{bait, "0a0b0c0d0000000100000003", true, false}, // a new file by the bait's name: not what blocks the guard
		{bait, "", true, true},                          // its identity couldn't be read: by name
		{`C:\Users\bob\other.db`, "", true, false},
		{`\\localhost\C$` + bait[2:], "ffff000000000001", true, true}, // through the share: the share's identity isn't trusted
		{`\\localhost\C$\Users\bob\other.db`, id, true, true},         // (but the same identity is the same file)
		{`\\localhost\C$\Users\bob\other.db`, "", true, false},
		{`\\fileserver\share\Login Data`, "", true, false}, // another computer's file
		{"", "", true, false},
		{bait, "", false, true}, // the bait's own identity couldn't be read
		{`C:\x`, id, false, false},
	} {
		if got := isBaitHandle(c.name, c.hid, bait, id, c.idOK, local, same); got != c.want {
			t.Errorf("%q id %q (bait's read %v): %v, want %v", c.name, c.hid, c.idOK, got, c.want)
		}
	}
}

// The search indexer holding a bait a moment after a catch (test beta.22:
// SearchProtocolHost read it in the same second as the caught certutil):
// nothing of it is closed (it isn't what ABA froze for that bait), and it
// isn't named in a "held open" alert (a false alarm ordinary people would
// see): a log line, and the guard comes back when it lets go. An unsigned
// program holding a bait still is; the frozen reader still is its own.
func TestTheIndexerHoldingABaitIsQuiet(t *testing.T) {
	indexer := blockedHolder{pid: 9868, image: "SearchProtocolHost.exe", windows: true}
	if got := takeBack([]heldBy{{pid: 9868}}); len(got) != 0 {
		t.Fatalf("taken back from the indexer: %v", got)
	}
	who, stuck, quiet, server := sortBlocked([]blockedHolder{indexer})
	if len(who) != 0 || len(stuck) != 0 || server || !reflect.DeepEqual(quiet, []string{"SearchProtocolHost.exe (pid 9868)"}) {
		t.Fatalf("who %q stuck %q quiet %q server %v", who, stuck, quiet, server)
	}
	who, stuck, quiet, _ = sortBlocked([]blockedHolder{indexer, {pid: 7001, image: `C:\Users\bob\AppData\Local\Temp\x.exe`}, {pid: 6000, image: "certutil.exe", frozen: true, windows: true}})
	if !reflect.DeepEqual(who, []string{`C:\Users\bob\AppData\Local\Temp\x.exe (pid 7001)`}) || !reflect.DeepEqual(stuck, []string{"certutil.exe (pid 6000)"}) || len(quiet) != 1 {
		t.Fatalf("who %q stuck %q quiet %q", who, stuck, quiet)
	}
	if who, _, _, server := sortBlocked([]blockedHolder{{pid: 4}}); !server || len(who) != 1 {
		t.Fatalf("the file server: %q %v", who, server)
	}
}

func TestShareRecoveryFacts(t *testing.T) {
	hs := []loopback.Holder{{ID: 1, User: "alice", Here: true}, {ID: 2, User: "bob", From: []string{"other"}}, {ID: 3, User: "alice", Here: true}}
	c := decideShare(hs, "")
	for _, tc := range []struct {
		check shareCheck
		want  string
	}{
		{shareCheck{}, "unverified"},
		{shareCheck{verified: true, closed: 3, newOpen: 1}, "unverified"},
		{shareCheck{verified: true, stillOpen: 1}, "open"},
		{shareCheck{verified: true, closed: 2}, "unlisted"},
		{shareCheck{verified: true, closed: 3}, "closed"},
	} {
		sh := shareOf(hs, shareRecovery(c, tc.check))
		src := sh.Origins()
		if sh.Status() != tc.want || len(src) != 2 || src[0].User != "alice" || !src[0].Here || len(src[0].From) != 0 || src[1].User != "bob" || src[1].Here || src[1].From[0] != "other" {
			t.Fatalf("%+v %+v", sh, src)
		}
	}
}
