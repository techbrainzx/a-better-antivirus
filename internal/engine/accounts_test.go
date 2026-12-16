package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountStoreOwner(t *testing.T) {
	u := config.UserInfo{SID: "second", Name: "Sam"}
	e := &Engine{cfg: &config.Config{User: config.UserInfo{SID: "first"}}, byAccount: map[string]config.UserInfo{config.AccountID(u.SID): u}}
	id := config.AccountBaitID(u.SID, "keyring")
	if !Guarded(baits.Store{ID: id, Kind: baits.StoreKeys}) || baits.AppID(id) != "keyring" {
		t.Fatal("secondary account's system password store lost its protection")
	}
	if e.baitUser(id).SID != u.SID || e.baitUser("keyring").SID != "first" || e.baitUser(config.AccountBaitID("gone", "keyring")).SID != "" {
		t.Fatal("assigned a real store to the wrong owner")
	}
}

func TestAccountRealDataTrustIsLocal(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	cfg.User.SID, cfg.User.Name = "primary", "Alex"
	st := config.NewState()
	u := config.UserInfo{SID: "other", Name: "Sam", Profile: t.TempDir()}
	st.Accounts = map[string]config.Account{"primary": {Name: "Alex"}, "other": {Name: "Sam"}}
	st.RecordOwner(u)
	cfg.Ignore = []config.IgnoreRule{{Path: downloaded(), AccountID: config.AccountID("primary"), Baits: []string{config.RealDataBait}}}
	e.Configure(cfg, st)
	const primary, secondary = 424510, 424511
	ops.images[primary], ops.images[secondary] = downloaded(), downloaded()
	e.HandleRealRead(chromeRead(t, primary, downloaded()))
	if ops.frozen(primary) || len(ops.alerts()) != 0 {
		t.Fatal("primary rule not applied")
	}
	event := chromeRead(t, secondary, downloaded())
	event.Real.ID = config.AccountBaitID(u.SID, event.Real.ID)
	e.HandleRealRead(event)
	as := ops.alerts()
	if !ops.frozen(secondary) || len(as) != 1 || len(as[0].Baits) != 1 || as[0].Baits[0].AccountID != config.AccountID(u.SID) || as[0].Baits[0].Account != u.Name {
		t.Fatalf("trusted the wrong user or assigned wrong owner %+v", as)
	}
}

func TestAccountMixedRealCatchKeepsBothOwners(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	cfg.User.SID, cfg.User.Name = "first", "Alex"
	u := config.UserInfo{SID: "second", Name: "Sam", Profile: t.TempDir()}
	st := config.NewState()
	st.Accounts = map[string]config.Account{"first": {Name: "Alex"}, "second": {Name: "Sam"}}
	st.RecordOwner(u)
	e.Configure(cfg, st)
	const pid = 424518
	ops.images[pid] = downloaded()
	oa := chromeRead(t, pid, downloaded())
	e.HandleRealRead(oa)
	list := ops.alerts()
	if len(list) != 1 {
		t.Fatalf("expected one catch, got %d", len(list))
	}
	oa.Real.ID = config.AccountBaitID(u.SID, oa.Real.ID)
	if !e.foldReal(oa, list[0]) || e.foldReal(oa, list[0]) {
		t.Fatal("expected exactly one additional owner")
	}
	if hits := list[0].Baits; len(hits) != 2 || hits[0].AccountID != config.AccountID("first") || hits[1].AccountID != config.AccountID(u.SID) {
		t.Fatalf("owners %+v", hits)
	}
}
