//go:build !windows

package install

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	_ "github.com/vulnix0x4/a-better-antivirus/internal/baits/baitstest"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Exercise the actual create/remove guard with two disposable homes and
// store both copies under separate keys. No system state files or services.
func TestAccountBaitsStaySeparate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root test account")
	}
	person := func(name, id string) config.UserInfo {
		dir := t.TempDir()
		return config.UserInfo{SID: id, Name: name, Profile: dir, Desktop: filepath.Join(dir, "Desktop"), Documents: filepath.Join(dir, "Documents"), LocalAppData: filepath.Join(dir, "local"), RoamingAppData: filepath.Join(dir, "roaming")}
	}
	primary, second := person("Alex", "99999999"), person("Sam", strconv.Itoa(os.Getuid()))
	const id = "home-passwords"
	if _, ok := baits.ByID(id); !ok {
		t.Fatal("missing fixture catalog")
	}
	cfg := &config.Config{User: primary, Baits: []config.BaitConfig{{ID: id}}}
	st := config.NewState()
	if r := syncBaitsIn(st, cfg, &config.Secrets{}); len(r.errs) > 0 {
		t.Fatal(r.errs)
	}
	first := st.Baits[id]
	if first == nil || len(first.Files) == 0 {
		t.Fatal("first bait missing")
	}
	cfg.Baits = append(cfg.Baits, config.BaitConfig{ID: "custom-1", Path: filepath.Join(primary.Profile, "personal-file")})
	plan := profilePlan(cfg, st, second)
	if len(plan.Baits) != 1 || plan.Baits[0].ID != id || plan.User.Variant == "" {
		t.Fatalf("selection %+v", plan.Baits)
	}
	var a config.Account
	if err := syncProfile(st, plan, &a); err != nil {
		t.Fatal(err)
	}
	key := config.AccountBaitID(second.SID, id)
	copy := st.Baits[key]
	if copy == nil || copy.Owner != second.SID || len(copy.Files) == 0 || !paths.Under(copy.Files[0].Path, second.Profile) {
		t.Fatal("wrong target")
	}
	index := baits.Index(st)
	if index[paths.Key(first.Files[0].Path)] != id || index[paths.Key(copy.Files[0].Path)] != key {
		t.Fatal("one account shadowed the other")
	}
	cfg.Baits = cfg.Baits[:1]
	syncBaitsIn(st, cfg, &config.Secrets{})
	if st.Baits[key] != copy {
		t.Fatal("primary reconciliation removed secondary bait")
	}
	cfg.AccountsOff = map[string]bool{second.SID: true}
	a.Off = true
	if err := syncProfile(st, profilePlan(cfg, st, second), &a); err != nil {
		t.Fatal(err)
	}
	if st.BaitOwners[second.SID].SID != "" || st.Baits[key] != nil || st.Baits[id] != first || st.Protected != primary.SID {
		t.Fatal("disabled the wrong account")
	}
	if _, err := os.Stat(first.Files[0].Path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copy.Files[0].Path); !os.IsNotExist(err) {
		t.Error("secondary bait stayed after opt-out")
	}
}
