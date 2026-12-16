package recorder

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestStoreCheckAcrossAccountsAndProfiles(t *testing.T) {
	c := NewStoreCheck()
	c.Observe("ssh", baits.StoreKeys, 2, false)
	c.Observe("chrome-profile", baits.StoreBrowser, 1, true)
	c.Observe(config.AccountBaitID("private-user", "chrome-first"), baits.StoreBrowser, 2, false)
	c.Observe("chrome-profile", baits.StoreBrowser, 1, true)
	c.Observe("firefox-profile", baits.StoreBrowser, 2, true)
	c.Observe("firefox-profile", baits.StoreBrowser, 0, false) // another root with no real files
	c.Observe("discord", baits.StoreSession, 0, true)
	got, err := json.Marshal(c.Snapshot(time.Unix(1, 0)))
	const want = `{"checkedAt":"1970-01-01T00:00:01Z","apps":[{"app":"chrome","kind":"browser","state":"partial"},{"app":"firefox","kind":"browser","state":"watched"},{"app":"ssh","kind":"keys","state":"unwatched"}]}`
	if err != nil || string(got) != want {
		t.Fatalf("snapshot = %s (%v)", got, err)
	}
}

func TestStoreCheckEmptyUnknownAndBounded(t *testing.T) {
	at := time.Unix(1, 0)
	c := NewStoreCheck()
	if c.Snapshot(at).Apps != nil {
		t.Fatal("no stores checked should be inconclusive")
	}
	c.Observe("chrome-profile", baits.StoreBrowser, 0, false)
	if a := c.Snapshot(at).Apps; a == nil || len(a) != 0 {
		t.Fatal("no real files should give a fresh empty list")
	}
	for _, bad := range []appKind{{"/private/path", "keys"}, {"chrome-profile", "error text"}, {"ssh", "wallet"}, {"chrome-profile@unlisted", "browser"}} {
		c := NewStoreCheck()
		c.Observe("ssh", "keys", 1, true)
		c.Observe(bad.app, bad.kind, 1, false)
		if a := c.Snapshot(at).Apps; a != nil {
			t.Fatalf("unknown outcome implied coverage: %+v", a)
		}
	}
	for i := 0; i <= MaxCoverageApps; i++ {
		id := fmt.Sprintf("store-%d", i)
		c.catalog.variants[appKind{id, "keys"}] = id
		c.Observe(id, "keys", 1, true)
	}
	if len(c.apps) != MaxCoverageApps || c.Snapshot(at).Apps != nil {
		t.Fatal("excess results should invalidate the check without growing the snapshot")
	}
}

func TestStoreCheckMonitoringSwitches(t *testing.T) {
	cfg := &config.Config{NoRealData: true}
	if !WatchesStores(cfg) {
		t.Fatal("recorder alone watches stores")
	}
	cfg.NoRecorder, cfg.Activity.On = true, true
	if WatchesStores(cfg) {
		t.Fatal("network activity alone doesn't watch stores")
	}
	cfg.NoRealData = false
	if !WatchesStores(cfg) {
		t.Fatal("real data protection needs watches")
	}
	cfg.NoRealData, cfg.Untrusted = true, []config.UntrustedFolder{{}}
	if !WatchesStores(cfg) {
		t.Fatal("untrusted folders need watches")
	}
}

func TestStoreCheckCatalogLabelsAndKinds(t *testing.T) {
	c := NewStoreCheck()
	for _, target := range []appKind{{"git-credentials", "keys"}, {"discord", "session"}, {"exodus", "wallet"}, {"filezilla", "app"}, {"chrome-profile", "browser"}} {
		c.Observe(target.app, target.kind, 1, true)
	}
	rows := c.Snapshot(time.Unix(1, 0)).Apps
	if len(rows) != 5 {
		t.Fatalf("missing catalog identities: %+v", rows)
	}
	if name := c.catalog.Name("git-credentials", "keys"); name != "saved git passwords" {
		t.Fatalf("expected catalog label without path, got %q", name)
	}
}
