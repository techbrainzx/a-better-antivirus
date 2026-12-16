package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRecorderAuditOwnership(t *testing.T) {
	a := UserInfo{SID: "primary", Profile: "a"}
	b := UserInfo{SID: "secondary", Profile: "b", LocalAppData: "redirected"}
	st := NewState()
	st.Accounts = map[string]Account{b.SID: {Off: true}}
	st.RecordOwner(b)
	const dir = "Redirected"
	st.RecorderDirs = []string{dir}
	if st.RecorderOwner(dir, a).SID != a.SID {
		t.Fatal("legacy rule switched accounts")
	}
	before := restoreKey(st)
	st.RecorderOwners = map[string]string{strings.ToLower(dir): b.SID}
	if before == restoreKey(st) {
		t.Fatal("binding didn't renew the backup")
	}
	st.RecordOwner(a)
	blob, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var recovered State
	if err = json.Unmarshal(blob, &recovered); err != nil {
		t.Fatal(err)
	}
	if u := recovered.RecorderOwner(dir, a); u.SID != b.SID || u.LocalAppData != b.LocalAppData {
		t.Fatal("lost ownership across restart")
	}
	cfg := &Config{User: a, AccountsOff: map[string]bool{b.SID: true}}
	if users := recovered.ProtectedUsers(cfg); len(users) != 1 || users[0].SID != a.SID {
		t.Fatal("pending cleanup re-enabled the account")
	}
	recovered.SetRecorderRules(a.SID, nil, nil)
	if _, ok := recovered.BaitOwners[b.SID]; ok {
		t.Fatal("retained disabled owner after cleanup")
	}
	st.BaitOwners[b.SID] = a
	if u := st.RecorderOwner(dir, a); u.SID != b.SID || u.Profile != "" || u.LocalAppData != "" {
		t.Fatal("accepted mismatched owner data")
	}
}
