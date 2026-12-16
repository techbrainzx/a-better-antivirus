package alerts

import (
	"strings"
	"testing"
)

// An alert about a bait read through a network share names who it was
// (the account, the computer), never "ABA".
func TestShareAlertNamesWho(t *testing.T) {
	a := &Alert{Share: &Share{Users: []string{"eve"}, From: []string{"192.168.1.77"}}}
	if n := a.ShownName(); n != "eve on 192.168.1.77" {
		t.Errorf("%q", n)
	}
	a.Share = &Share{Users: []string{"bob"}, Here: true}
	if n := a.ExeName(); n == "ABA" || !strings.HasPrefix(n, "bob on this ") {
		t.Errorf("%q", n)
	}
	if n := (&Alert{}).ExeName(); n != "ABA" {
		t.Errorf("an alert ABA raised itself: %q", n)
	}
}
