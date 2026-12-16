package loopback

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// Holders: only the server's opens of the bait itself, and whose they are:
// from this PC (any of its names or addresses), from another computer, or
// both for one account.
func TestHoldersSayWhose(t *testing.T) {
	h := &Hosts{Names: map[string]bool{"localhost": true, "pc-1": true}, IPs: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.10"): true}}
	same := strings.EqualFold
	bait := `C:\Users\bob\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data`
	opens := []ServerOpen{
		{ID: 1, Path: bait, User: "bob"},
		{ID: 2, Path: `C:\Users\bob\Documents\report.docx`, User: "bob"}, // not the bait: never one of them
		{ID: 3, Path: strings.ToUpper(bait), User: `WORKGROUP\eve`},
		{ID: 4, Path: bait + "-journal", User: "bob"}, // (a file next to it: not it)
	}
	sessions := []Session{
		{Client: `\\127.0.0.1`, User: "bob"},
		{Client: `\\[::1]`, User: "bob"},
		{Client: `\\192.168.1.10`, User: "bob"},
		{Client: `\\192.168.1.77`, User: "eve"},
		{Client: `\\LAPTOP-7`, User: "eve"},
		{Client: `\\192.168.1.77`, User: "eve"},
	}
	got := Holders(bait, opens, sessions, h, same)
	want := []Holder{{ID: 1, User: "bob", Here: true}, {ID: 3, User: `WORKGROUP\eve`, From: []string{"192.168.1.77", "LAPTOP-7"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if len(Holders(bait, nil, sessions, h, same)) != 0 {
		t.Error("no opens: no holders")
	}
}
