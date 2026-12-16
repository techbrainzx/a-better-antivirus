package install

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// personHome is a test person's home folder and account id, shaped like a
// real one: the person owns their home. Run by root (ABA's service runs as
// root), the person is account 1000 and the folder is handed to it; run by
// anyone else, the person is whoever runs the test.
func personHome(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS == "windows" || os.Getuid() != 0 {
		return home, strconv.Itoa(os.Getuid())
	}
	// The temporary folder above it is root's alone: let the person pass through.
	if err := os.Chmod(filepath.Dir(home), 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	return home, "1000"
}

// A decoy ABA planted with older fake content (before honey hosts) is
// planted again with today's when it's still exactly as ABA left it, and
// left alone when anything changed it.
func TestRefreshDecoys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("plants files with their audit rules: Linux and macOS test folders only")
	}
	plant := func(t *testing.T) (*config.Config, *config.State, string) {
		home, sid := personHome(t)
		u := config.UserInfo{SID: sid, Name: "tester", Profile: home, Documents: filepath.Join(home, "Documents"),
			Desktop: filepath.Join(home, "Desktop"), RoamingAppData: filepath.Join(home, ".config"), LocalAppData: filepath.Join(home, ".local", "share")}
		cfg := config.Default()
		cfg.User = u
		cfg.Baits = []config.BaitConfig{{ID: "documents-passwords"}, {ID: "seed-phrase"}}
		st := config.NewState()
		if r := syncBaitsIn(st, cfg, &config.Secrets{}); len(r.errs) > 0 {
			t.Fatalf("planting: %q", r.errs)
		}
		bs := st.Baits["documents-passwords"]
		if bs == nil || bs.Content != 1 || st.Baits["seed-phrase"].Content != 0 {
			t.Fatalf("content revisions on record: %+v", bs)
		}
		// As an ABA from before planted it: the old kind of content, no
		// revision on record.
		p := bs.Files[0].Path
		old := []byte("# keep this private!!\r\n\r\nwork vpn       jmarsh / Summer2019!\r\n")
		if err := os.WriteFile(p, old, 0o600); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(p)
		bs.Files[0].Size, bs.Files[0].ModTime, bs.Content = fi.Size(), fi.ModTime(), 0
		return cfg, st, p
	}
	domain := func(st *config.State) string { return baits.HoneyDomainOf(st.Persona) }

	t.Run("untouched: refreshed", func(t *testing.T) {
		cfg, st, p := plant(t)
		seedAt := st.Baits["seed-phrase"].CreatedAt
		refreshed, left := refreshIn(st, cfg, &config.Secrets{})
		if len(refreshed) != 1 || refreshed[0] != "documents-passwords" || len(left) != 0 {
			t.Fatalf("refreshed %v, left %v", refreshed, left)
		}
		bs := st.Baits["documents-passwords"]
		b, _ := os.ReadFile(bs.Files[0].Path)
		if bs.Content != 1 || bs.Status != "ok" || bs.Files[0].Path != p || !strings.Contains(string(b), "."+domain(st)) {
			t.Fatalf("after: %+v\n%s", bs, b)
		}
		if !st.Baits["seed-phrase"].CreatedAt.Equal(seedAt) {
			t.Errorf("a bait with nothing new was planted again")
		}
		// Once is enough.
		if again, _ := refreshIn(st, cfg, &config.Secrets{}); len(again) != 0 {
			t.Errorf("refreshed again: %v", again)
		}
	})
	t.Run("changed since: left alone", func(t *testing.T) {
		cfg, st, p := plant(t)
		edited := []byte("# keep this private!!\r\n\r\nmy own line\r\n")
		time.Sleep(10 * time.Millisecond)
		if err := os.WriteFile(p, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		refreshed, left := refreshIn(st, cfg, &config.Secrets{})
		if len(refreshed) != 0 || len(left) != 1 || !strings.Contains(left[0], "changed after ABA made it") {
			t.Fatalf("refreshed %v, left %v", refreshed, left)
		}
		if b, _ := os.ReadFile(p); string(b) != string(edited) {
			t.Fatalf("the edited file was rewritten:\n%s", b)
		}
		if st.Baits["documents-passwords"].Content != 0 {
			t.Errorf("marked refreshed")
		}
	})
	t.Run("a file of yours made a bait: left alone", func(t *testing.T) {
		cfg, st, _ := plant(t)
		st.Baits["documents-passwords"].Files[0].Created = false
		if refreshed, left := refreshIn(st, cfg, &config.Secrets{}); len(refreshed) != 0 || len(left) != 1 || !strings.Contains(left[0], "file of yours") {
			t.Fatalf("refreshed %v, left %v", refreshed, left)
		}
	})
}

// After an update, a second account's decoys from before are planted again
// too (the account check, at the latest when that person signs in), not
// only the account that ran the update; one the person changed is left
// alone; and nothing is planted again a second time.
func TestRefreshDecoysSecondAccount(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("plants files with their audit rules: Linux and macOS test folders only")
	}
	person := func(name, id string) config.UserInfo {
		home := t.TempDir()
		os.MkdirAll(filepath.Join(home, "Documents"), 0o700)
		return config.UserInfo{SID: id, Name: name, Profile: home, Documents: filepath.Join(home, "Documents"),
			Desktop: filepath.Join(home, "Desktop"), RoamingAppData: filepath.Join(home, ".config"), LocalAppData: filepath.Join(home, ".local", "share")}
	}
	plant := func(t *testing.T) (*config.Config, *config.State, config.UserInfo, *config.Account) {
		cfg := config.Default()
		cfg.User = person("first", "99999999")
		cfg.Baits = []config.BaitConfig{{ID: "documents-passwords"}, {ID: "seed-phrase"}}
		st := config.NewState()
		if r := syncBaitsIn(st, cfg, &config.Secrets{}); len(r.errs) > 0 {
			t.Fatalf("planting: %q", r.errs)
		}
		second := person("second", strconv.Itoa(os.Getuid()))
		a := &config.Account{}
		if err := syncProfile(st, profilePlan(cfg, st, second), a); err != nil {
			t.Fatal(err)
		}
		// As an older version planted the second account's: old content,
		// no revision on record.
		bs := st.Baits[config.AccountBaitID(second.SID, "documents-passwords")]
		if bs == nil || len(bs.Files) == 0 || bs.Content != 1 {
			t.Fatalf("second account's decoy: %+v", bs)
		}
		p := bs.Files[0].Path
		if err := os.WriteFile(p, []byte("# keep this private!!\r\n\r\nwork vpn       jmarsh / Summer2019!\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(p)
		bs.Files[0].Size, bs.Files[0].ModTime, bs.Content = fi.Size(), fi.ModTime(), 0
		return cfg, st, second, a
	}
	if os.Geteuid() == 0 {
		t.Skip("requires a non-root test account")
	}
	key := config.AccountBaitID(strconv.Itoa(os.Getuid()), "documents-passwords")

	t.Run("untouched: refreshed once", func(t *testing.T) {
		cfg, st, second, a := plant(t)
		firstAt := st.Baits["documents-passwords"].CreatedAt
		if !accountStale(st, second.SID) {
			t.Fatal("the account check doesn't see the old decoy")
		}
		if accountStale(st, cfg.User.SID) {
			t.Error("the first account counted as stale")
		}
		if err := syncProfile(st, profilePlan(cfg, st, second), a); err != nil {
			t.Fatal(err)
		}
		bs := st.Baits[key]
		if bs == nil || bs.Content != 1 || bs.Status != "ok" {
			t.Fatalf("after: %+v", bs)
		}
		b, _ := os.ReadFile(bs.Files[0].Path)
		if strings.Contains(string(b), "Summer2019") || !strings.Contains(string(b), "."+baits.HoneyDomainOf(a.Persona)) {
			t.Fatalf("not planted again with today's content:\n%s", b)
		}
		if !st.Baits["documents-passwords"].CreatedAt.Equal(firstAt) {
			t.Error("the first account's decoy was planted again")
		}
		if accountStale(st, second.SID) {
			t.Error("still stale after the refresh: it would be planted again on every check")
		}
		at := bs.CreatedAt
		if err := syncProfile(st, profilePlan(cfg, st, second), a); err != nil {
			t.Fatal(err)
		}
		if !st.Baits[key].CreatedAt.Equal(at) {
			t.Error("planted again a second time")
		}
	})
	t.Run("changed since: left alone", func(t *testing.T) {
		cfg, st, second, a := plant(t)
		p := st.Baits[key].Files[0].Path
		edited := []byte("# keep this private!!\r\n\r\nmy own line\r\n")
		time.Sleep(10 * time.Millisecond)
		if err := os.WriteFile(p, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		if accountStale(st, second.SID) {
			t.Error("a changed decoy counts as stale: the account check would run on every look")
		}
		if err := syncProfile(st, profilePlan(cfg, st, second), a); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != string(edited) {
			t.Fatalf("the edited file was rewritten:\n%s", b)
		}
		if st.Baits[key].Content != 0 {
			t.Error("marked refreshed")
		}
	})
}

// A fake Firefox planted before logins.db (content revision 1, no logins.db)
// gets one at the update's refresh; a logins.db that isn't ABA's is never
// written over.
func TestRefreshAddsFirefoxLoginsDB(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("plants files with their audit rules: Linux and macOS test folders only")
	}
	ff := "firefox" // (the fake Firefox: on macOS the catalogue has only its profile, "firefox-profile")
	if runtime.GOOS == "darwin" {
		ff = "firefox-profile"
	}
	plant := func(t *testing.T) (*config.Config, *config.State, string) {
		home, sid := personHome(t)
		u := config.UserInfo{SID: sid, Name: "tester", Profile: home, Documents: filepath.Join(home, "Documents"),
			Desktop: filepath.Join(home, "Desktop"), RoamingAppData: filepath.Join(home, ".config"), LocalAppData: filepath.Join(home, ".local", "share")}
		cfg := config.Default()
		cfg.User = u
		cfg.Baits = []config.BaitConfig{{ID: ff}}
		st := config.NewState()
		if r := syncBaitsIn(st, cfg, &config.Secrets{}); len(r.errs) > 0 {
			t.Fatalf("planting: %q", r.errs)
		}
		bs := st.Baits[ff]
		if bs == nil || bs.Content != baits.ContentRev(ff) {
			t.Fatalf("on record: %+v", bs)
		}
		// As the previous version planted it: no logins.db.
		var db string
		kept := bs.Files[:0]
		for _, f := range bs.Files {
			if filepath.Base(f.Path) == "logins.db" {
				db = f.Path
				os.Remove(f.Path)
				continue
			}
			kept = append(kept, f)
		}
		if db == "" {
			t.Fatal("the fake Firefox has no logins.db")
		}
		bs.Files, bs.Content = kept, 1
		return cfg, st, db
	}
	t.Run("untouched: gets one", func(t *testing.T) {
		cfg, st, db := plant(t)
		refreshed, left := refreshIn(st, cfg, &config.Secrets{})
		if len(refreshed) != 1 || len(left) != 0 {
			t.Fatalf("refreshed %v, left %v", refreshed, left)
		}
		if b, err := os.ReadFile(db); err != nil || !strings.HasPrefix(string(b), "SQLite format 3\x00") {
			t.Fatalf("no logins.db after the refresh: %v", err)
		}
	})
	t.Run("a logins.db not ABA's: never written over", func(t *testing.T) {
		cfg, st, db := plant(t)
		mine := []byte("not ABA's")
		if err := os.WriteFile(db, mine, 0o600); err != nil {
			t.Fatal(err)
		}
		refreshIn(st, cfg, &config.Secrets{})
		if b, _ := os.ReadFile(db); string(b) != string(mine) {
			t.Fatalf("written over: %q", b[:min(len(b), 20)])
		}
	})
}
