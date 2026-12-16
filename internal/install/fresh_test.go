package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A data folder found before a first install is used only if it and every
// settings file and folder in it pass the check (S05): one planted file, in
// the folder or in the seal's, is enough to start from the defaults.
func TestGenuineDataDir(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"config.json", "state.json", "alerts/a.json", "seal/config.json", "seal/timed/x.json"} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(dir, p), []byte("{}"), 0o600)
	}
	var seen []string
	all := func(p string) error { seen = append(seen, strings.TrimPrefix(p, dir)); return nil }
	if err := genuineDataDir(dir, all); err != nil {
		t.Fatalf("all of it ABA's: %v", err)
	}
	for _, want := range []string{"", "/config.json", "/state.json", "/seal", "/seal/config.json", "/seal/timed", "/seal/timed/x.json"} {
		want = filepath.FromSlash(want)
		found := false
		for _, s := range seen {
			found = found || s == want
		}
		if !found {
			t.Errorf("%q not checked (checked %q)", want, seen)
		}
	}
	for _, bad := range []string{"", "config.json", "state.json", filepath.Join("seal", "timed", "x.json"), "seal"} {
		bad := filepath.Join(dir, bad)
		err := genuineDataDir(dir, func(p string) error {
			if p == bad {
				return errors.New("made by someone else")
			}
			return nil
		})
		if err == nil {
			t.Errorf("%s someone else's: used", bad)
		}
	}
	// The alerts aren't settings: not looked at.
	if err := genuineDataDir(dir, func(p string) error {
		if strings.Contains(p, "alerts") {
			return errors.New("x")
		}
		return nil
	}); err != nil {
		t.Errorf("alerts: %v", err)
	}
}

// A folder swapped in after setup's first look (between the check and the
// settings step) isn't read: setup uses ABA's defaults, and the folder is
// moved aside.
func TestSettingsSwappedInAreNotUsed(t *testing.T) {
	dir := t.TempDir()
	owners := map[string]string{}
	check := func(p string) error {
		if owners[p] == "person" {
			return errors.New("made by a person")
		}
		return nil
	}
	if err := genuineDataDir(dir, check); err != nil {
		t.Fatal(err)
	}
	moved := 0
	recheckFresh = func() error { return genuineDataDir(dir, check) }
	redoDataDir = func() error { moved++; return nil }
	beforeSettings = func() {
		p := filepath.Join(dir, "config.json")
		os.WriteFile(p, []byte(`{"agentsTrusted":true}`), 0o600)
		owners[p] = "person"
	}
	t.Cleanup(func() { recheckFresh, redoDataDir, beforeSettings = nil, nil, func() {} })
	old, err := settingsToKeep()
	if old != nil || !errors.Is(err, config.ErrNotInstalled) || moved != 1 {
		t.Fatalf("got %v, %v, moved %d", old, err, moved)
	}
	cfg, err := setupSettings(Options{Preset: "balanced"}, old, err)
	if err != nil || cfg == nil {
		t.Fatalf("defaults: %v", err)
	}
	if def := config.Default(); def.ApplyPreset("balanced") == nil && cfg.Preset != def.Preset {
		t.Errorf("not the defaults: %s", cfg.Preset)
	}
	// It can't be moved aside: setup stops rather than read it.
	redoDataDir = func() error { return errors.New("busy") }
	if old, err := settingsToKeep(); old != nil || err == nil || errors.Is(err, config.ErrNotInstalled) {
		t.Fatalf("got %v, %v", old, err)
	}
}
