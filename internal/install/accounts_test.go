package install

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountPromotionPreservesOwners(t *testing.T) {
	a, b := config.UserInfo{SID: "a"}, config.UserInfo{SID: "b"}
	st := config.NewState()
	st.Protected = a.SID
	st.Persona = map[string]string{"name": "primary"}
	st.Accounts = map[string]config.Account{"a": {Name: "Alex"}, "b": {Name: "Sam", Persona: map[string]string{"name": "secondary"}}}
	const id = "home-passwords"
	first, second := &config.BaitState{ID: id, Owner: "a"}, &config.BaitState{ID: id, Owner: "b"}
	st.Baits[id] = first
	st.Baits[config.AccountBaitID("b", id)] = second
	st.Baits["custom-123"] = &config.BaitState{ID: "custom-123", Owner: "a"}
	if err := promoteProfile(st, b); err != nil {
		t.Fatal(err)
	}
	if len(st.Baits) != 3 || st.Baits[id] != second || st.Baits[config.AccountBaitID("a", id)] != first || st.Baits["custom-123"].Owner != "a" || st.Persona["name"] != "secondary" || st.Accounts["a"].Persona["name"] != "primary" {
		t.Fatalf("lost ownership: %+v", st.Baits)
	}
}

func TestAccountRejectsHomeMismatch(t *testing.T) {
	home := t.TempDir()
	st := config.NewState()
	st.RecordOwner(config.UserInfo{SID: "other", Profile: home})
	plan := &config.Config{User: config.UserInfo{SID: "other", Profile: filepath.Join(home, "someone")}}
	if err := syncProfile(st, plan, &config.Account{}); err == nil {
		t.Fatal("reused account ID with a different home")
	}
	plan.User.Profile = home
	plan.Baits = []config.BaitConfig{{ID: "custom-1", Path: filepath.Join(home, "file")}}
	if err := syncProfile(st, plan, &config.Account{}); err == nil {
		t.Fatal("cross-profile custom file")
	}
}
