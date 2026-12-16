package config

import (
	"encoding/json"
	"testing"
	"time"
)

func defenderLine(ok bool, state string) HealthItem {
	h := HealthItem{Name: "Defender status", OK: ok, Key: "defender", State: state, Detail: "Windows Defender is off on this PC, so ABA can't watch it for tampering"}
	if ok {
		h.Detail, h.State = "on", ""
	}
	return h
}

func TestKnowAndSpeakAgain(t *testing.T) {
	st := NewState()
	st.Health = []HealthItem{{Name: "Baits", OK: true}, defenderLine(false, "disabled")}
	if !st.Health[1].Bad() {
		t.Fatal("Defender off isn't a problem before anyone said anything")
	}
	if st.Know("defender", "removed", time.Now()) {
		t.Fatal("acknowledged a state that isn't the case (the page was out of date)")
	}
	if st.Know("baits", "", time.Now()) {
		t.Fatal("acknowledged a line with no key")
	}
	if !st.Know("defender", "disabled", time.Now()) || st.Health[1].Bad() {
		t.Fatal("I know didn't quiet it")
	}

	// It stays quiet across restarts (the state file) and health checks.
	b, _ := json.Marshal(st)
	var back State
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	fresh := []HealthItem{{Name: "Baits", OK: true}, defenderLine(false, "disabled")}
	if ApplyKnown(fresh, back.Known) || fresh[1].Bad() {
		t.Fatal("not quiet after a restart and a new health check")
	}
	// A check that didn't say anything about it this time keeps it.
	if ApplyKnown([]HealthItem{{Name: "Baits", OK: true}}, back.Known) || len(back.Known) != 1 {
		t.Fatal("dropped while the line wasn't there")
	}

	// Each change speaks again: another state...
	k := map[string]KnownState{"defender": back.Known["defender"]}
	changed := []HealthItem{defenderLine(false, "rtp-off")}
	if ApplyKnown(changed, k) || !changed[0].Bad() {
		t.Fatal("a new state stayed quiet")
	}
	// ...but Defender's acknowledgement isn't dropped by a check (a wrong
	// reading around a reboot or an update used to drop it): back to the
	// state the person knows about, it's quiet again.
	if len(k) != 1 {
		t.Fatal("a check dropped what the person said they know about Defender")
	}
	if ApplyKnown([]HealthItem{defenderLine(true, "")}, k) || len(k) != 1 {
		t.Fatal("a check that read Defender on dropped it")
	}
	same := []HealthItem{defenderLine(false, "disabled")}
	if ApplyKnown(same, k); same[0].Bad() {
		t.Fatal("back to the state the person knows about: speaks")
	}
	// Only the service lets go of it (Defender read on for long enough).
	st2 := NewState()
	st2.Known = k
	st2.Health = []HealthItem{defenderLine(true, "")}
	if was, ok := st2.DropKnown("defender"); !ok || was.State != "disabled" || len(st2.Known) != 0 {
		t.Fatal("DropKnown")
	}
	if _, ok := st2.DropKnown("defender"); ok {
		t.Fatal("dropped twice")
	}
	off := []HealthItem{defenderLine(false, "disabled")}
	ApplyKnown(off, st2.Known)
	if !off[0].Bad() {
		t.Fatal("switched off again after being on for long enough: stayed quiet")
	}
	// Any other line's acknowledgement still goes at once.
	o := map[string]KnownState{"network-check": {State: "port"}}
	if !ApplyKnown([]HealthItem{{Name: "Network check", OK: true, Key: "network-check"}}, o) || len(o) != 0 {
		t.Fatal("another line's acknowledgement held")
	}
}

func TestTellMeAgain(t *testing.T) {
	st := NewState()
	st.Health = []HealthItem{defenderLine(false, "removed")}
	st.Know("defender", "removed", time.Unix(100, 0))
	if l := st.KnownList(); len(l) != 1 || l[0].Key != "defender" || l[0].State != "removed" || l[0].Detail == "" {
		t.Fatalf("list: %+v", l)
	}
	if !st.Unknow("defender") || !st.Health[0].Bad() || len(st.Known) != 0 {
		t.Fatal("Tell me again didn't bring it back")
	}
	if st.Unknow("defender") {
		t.Fatal("took back twice")
	}
}

func TestValidKnown(t *testing.T) {
	for _, ok := range [][2]string{{"defender", "removed"}, {"network-check", "offline"}, {"defender", "rtp-off"}} {
		if !ValidKnown(ok[0], ok[1]) {
			t.Errorf("%v refused", ok)
		}
	}
	for _, bad := range [][2]string{{"", "x"}, {"defender", ""}, {"-x", "y"}, {"defender", "--json"}, {"Defender", "x"}, {"a b", "x"}, {"defender", "x y"}} {
		if ValidKnown(bad[0], bad[1]) {
			t.Errorf("%v taken", bad)
		}
	}
}

func TestKnownDNSBlockOutlastsTheVPN(t *testing.T) {
	st := NewState()
	st.Health = []HealthItem{{Name: "DNS", Key: "netshield", State: "conflict", Detail: "not filtering: a VPN"}}
	st.Know("netshield", "conflict", time.Now())
	if ApplyKnown([]HealthItem{{Name: "DNS", OK: true, Key: "netshield"}}, st.Known) || len(st.Known) != 1 {
		t.Fatal("VPN off: the acknowledgement went")
	}
	again := []HealthItem{{Name: "DNS", Key: "netshield", State: "conflict"}}
	if ApplyKnown(again, st.Known); again[0].Bad() {
		t.Fatal("VPN on again: speaks again")
	}
	other := []HealthItem{{Name: "DNS", Key: "netshield", State: "port53"}}
	if ApplyKnown(other, st.Known); !other[0].Bad() {
		t.Fatal("another program took port 53: stayed quiet")
	}
	if StateOf("a") == StateOf("b") || !ValidKnown("undo", StateOf("x")) {
		t.Fatal("StateOf")
	}
}

func TestKnownChangeSurvivesRetirement(t *testing.T) {
	at := time.Unix(1234, 0)
	st := NewState()
	st.Health = []HealthItem{{Key: "network-check", State: "port53", Detail: "private@example.invalid"}}
	if !st.Know("network-check", "port53", at) {
		t.Fatal("could not acknowledge")
	}
	next := []HealthItem{{Key: "network-check", State: "different", Known: true}}
	st.ReviewKnown(next, at.Add(time.Minute))
	if !next[0].Bad() || len(st.Known) != 0 || len(st.KnownChanges) != 1 {
		t.Fatal("new state hidden or comparison lost")
	}
	got := st.KnownChanges[0]
	if got.Before != "port53" || got.Current != "different" || !got.Since.Equal(at) || !got.At.Equal(at.Add(time.Minute)) {
		t.Fatal(got)
	}
}
