package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

func TestRecorderAuditAccounts(t *testing.T) {
	a := config.UserInfo{SID: "S-1-5-21-1-2-3-1001", Profile: t.TempDir()}
	b := config.UserInfo{SID: "S-1-5-21-1-2-3-1002", Profile: t.TempDir(), LocalAppData: t.TempDir()}
	primary := baits.Store{ID: "browser", Root: a.Profile, Files: []string{"login"}}
	secondary := baits.Store{ID: config.AccountBaitID(b.SID, "browser"), Root: b.LocalAppData, Files: []string{"login"}}
	k := strings.ToLower(b.LocalAppData)
	fail := errors.New("refused")
	for _, scenario := range []string{"both", "already armed", "rearm", "disabled", "skipped", "mismatched SID", "malformed key", "foreign profile", "shared dir", "stored conflict", "unverified root", "denied inventory", "read failure", "write failure", "missing readback", "cleanup retry", "offline root", "busy", "changed account"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := &config.Config{User: a}
			st := config.NewState()
			st.Accounts = map[string]config.Account{b.SID: {}}
			st.RecordOwner(b)
			store := secondary
			stores := []baits.Store{primary, store}
			busy := map[string]time.Time{}
			prev := map[string]string{}
			now := time.Now()
			rules := map[string]bool{}
			var checked, writes, cleared, logged int
			switch scenario {
			case "already armed", "unverified root":
				rules[b.LocalAppData] = true
			case "rearm":
				prev[k] = b.LocalAppData
			case "disabled":
				cfg.AccountsOff = map[string]bool{b.SID: true}
			case "skipped":
				st.Accounts[b.SID] = config.Account{Skipped: "unavailable"}
			case "mismatched SID":
				st.BaitOwners[b.SID] = a
			case "malformed key":
				store.ID = "browser-acct-invalid"
			case "foreign profile":
				store.Root = a.Profile
			case "shared dir":
				stores = append(stores, baits.Store{ID: "second", Root: b.LocalAppData, Files: store.Files})
			case "stored conflict":
				st.SetRecorderRules(a.SID, []string{store.Root}, map[string]string{k: a.SID})
			case "cleanup retry", "offline root", "busy":
				rules[store.Root] = true
				st.SetRecorderRules(a.SID, []string{store.Root}, map[string]string{k: b.SID})
				if scenario == "cleanup retry" || scenario == "offline root" {
					cfg.AccountsOff = map[string]bool{b.SID: true}
					st.Accounts[b.SID] = config.Account{Off: true}
				} else {
					busy[k] = now
				}
			}
			stores[1] = store
			ops := recorderAuditOps{
				hold: func(u config.UserInfo, dir string, fn func(string) error) error {
					if paths.Same(dir, a.Profile) {
						if u.SID != a.SID {
							t.Fatal("wrong primary account")
						}
					} else if u.SID != b.SID || !paths.Same(u.LocalAppData, dir) {
						t.Fatal("wrong secondary account")
					} else if scenario == "offline root" && logged == 0 {
						return os.ErrNotExist
					} else if scenario == "unverified root" {
						return fail
					}
					return fn(dir)
				},
				has: func(dir string) (bool, error) {
					if dir == b.LocalAppData {
						checked++
						if scenario == "read failure" {
							return false, fail
						}
					}
					return rules[dir], nil
				},
				set: func(dir string) error {
					if dir == b.LocalAppData {
						writes++
						if st.RecorderOwners[k] != b.SID {
							t.Fatal("changed rule before saving the SID")
						}
						if scenario == "write failure" {
							return fail
						}
						if scenario == "missing readback" {
							return nil
						}
					}
					rules[dir] = true
					return nil
				},
				clear: func(dir string) error {
					cleared++
					if scenario == "cleanup retry" && cleared == 1 {
						return fail
					}
					delete(rules, dir)
					return nil
				},
				update: func(fn func(*config.State) error) error {
					if scenario == "denied inventory" {
						return fail
					}
					if scenario == "changed account" {
						st.BaitOwners[b.SID] = config.UserInfo{SID: b.SID, Profile: filepath.Join(b.Profile, "changed")}
					}
					return fn(st)
				},
				logf: func(string, ...any) { logged++ },
			}
			if scenario == "cleanup retry" || scenario == "offline root" {
				ops.reconcile(cfg, st, nil, nil, nil, now)
				first := 1
				if scenario == "offline root" {
					first = 0
				}
				if cleared != first || logged != 1 || !st.HasRecorderRules(b.SID) || st.BaitOwners[b.SID].SID != b.SID {
					t.Fatal("lost failed cleanup")
				}
				ops.reconcile(cfg, st, nil, nil, nil, now)
				if cleared != first+1 || st.HasRecorderRules(b.SID) || st.BaitOwners[b.SID].SID != "" {
					t.Fatal("cleanup retry failed")
				}
				return
			}
			armed, owners, why, gap := ops.reconcile(cfg, st, stores, prev, busy, now)
			switch scenario {
			case "both", "already armed", "rearm":
				if len(armed) != 2 || owners[k].SID != b.SID || len(why) != 0 || !st.HasRecorderRules(b.SID) || len(st.RecorderDirs) != 2 {
					t.Fatalf("not armed: %v, %v", armed, why)
				}
				if scenario == "already armed" && (checked != 1 || writes != 0) {
					t.Fatal("existing rule was rewritten")
				}
				if scenario == "rearm" && gap[store.ID] == "" {
					t.Fatal("gap missing")
				}
				armed, _, why, _ = ops.reconcile(cfg, st, stores, armed, nil, now)
				if len(armed) != 2 || len(why) != 0 || len(st.RecorderDirs) != 2 || writes > 1 {
					t.Fatal("second sync duplicated rules")
				}
			default:
				if armed[k] != "" || why[store.ID] == "" {
					t.Fatalf("unexpected success %v %v", armed, why)
				}
				if scenario != "write failure" && scenario != "missing readback" && writes > 0 {
					t.Fatal("unauthorized write")
				}
				if scenario == "busy" && (cleared != 1 || st.HasRecorderRules(b.SID)) {
					t.Fatal("busy folder rule not removed")
				}
				if scenario == "unverified root" && checked > 0 {
					t.Fatal("examined an unverified directory")
				}
			}
		})
	}
}
