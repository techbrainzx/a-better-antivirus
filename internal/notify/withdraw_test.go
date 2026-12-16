package notify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// Only a notification about an alert still waiting for an answer gets a
// tag, so only those are ever taken down.
func TestAskingTag(t *testing.T) {
	id := "20261210-150000-7f3a"
	cases := []struct {
		a    *alerts.Alert
		want string
	}{
		{&alerts.Alert{ID: id, Status: "open"}, id},
		{&alerts.Alert{ID: id, Status: "resolved"}, ""}, // only tells (came back after it was answered)
		{&alerts.Alert{ID: id, Test: true}, ""},         // ABA's safe test
		{&alerts.Alert{ID: "DEMO"}, ""},
		{&alerts.Alert{ID: "20261210-150000-7f3a'; Remove-Item"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := AskingTag(c.a); got != c.want {
			t.Errorf("AskingTag(%+v) = %q, want %q", c.a, got, c.want)
		}
	}
	if !ValidWithdraw(id) || ValidWithdraw(id+"-r") || ValidWithdraw("") || ValidWithdraw("../x") {
		t.Errorf("ValidWithdraw")
	}
	if got := tagsOf(id); len(got) != 3 || got[0] != id || got[1] != id+"-r" || got[2] != id+"-f" {
		t.Errorf("tagsOf = %v", got)
	}
}

// A notification that only tells more about an alert still waiting ("it
// tried to start again") has its own tag, so it never replaces the alert's
// own (the one with its buttons); both go when the alert is answered. One
// shown after the answer has none and stays (it asks nothing).
func TestFollowUpTag(t *testing.T) {
	id := "20261210-150000-7f3a"
	open := &alerts.Alert{ID: id, Status: "open"}
	follow, own, previous := FollowUpTag(open), AskingTag(open), id+"-r"
	if follow != id+"-f" || follow == own || follow == previous {
		t.Fatalf("follow-up %q, own %q, previous %q: not three tags", follow, own, previous)
	}
	gone := map[string]bool{}
	for _, tag := range tagsOf(id) {
		gone[tag] = true
	}
	if !gone[own] || !gone[previous] || !gone[follow] {
		t.Fatalf("answering doesn't take down all three: %v", tagsOf(id))
	}
	if got := FollowUpTag(&alerts.Alert{ID: id, Status: "resolved"}); got != "" {
		t.Fatalf("after the answer: %q", got)
	}
	for tag, want := range map[string]bool{id: true, id + "-r": true, id + "-f": true, id + "-r-f": false, id + "-x": false, "DEMO-f": false, "": false} {
		if validTag(tag) != want {
			t.Errorf("validTag(%q) = %v", tag, !want)
		}
	}
}
