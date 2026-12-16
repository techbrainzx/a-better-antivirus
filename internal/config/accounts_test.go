package config

import "testing"

func TestAccountWatchScope(t *testing.T) {
	c := &Config{User: UserInfo{SID: "primary"}, AccountsOff: map[string]bool{"other": true}}
	st := NewState()
	st.Accounts = map[string]Account{"primary": {}, "other": {}, "temp": {Skipped: "unavailable"}}
	for _, sid := range []string{"primary", "other", "temp", "legacy"} {
		st.Baits[sid] = &BaitState{ID: "doc", Owner: sid}
		st.RecordOwner(UserInfo{SID: sid, Profile: "/" + sid})
	}
	view := st.WatchState(c)
	if len(view.Baits) != 2 || view.Baits["other"] != nil || view.Baits["temp"] != nil || len(st.Baits) != 4 {
		t.Fatal("disabled records watched or no longer available to cleanup")
	}
	if got := st.ProtectedUsers(c); len(got) != 1 || got[0].SID != "primary" {
		t.Fatalf("enumerated inactive real stores %+v", got)
	}
	c.AccountsOff = nil
	if got := st.ProtectedUsers(c); len(got) != 2 || got[1].SID != "other" {
		t.Fatal("failed to restore coverage")
	}
}
