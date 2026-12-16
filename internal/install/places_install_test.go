package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Only this version's own bait places are installed: the shipped file is,
// a changed one isn't, and none at all is no error (the install keeps what
// it has, or the service fetches them).
func TestOurPlaces(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "baits", baits.PlacesFileName))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	os.WriteFile(good, real, 0o644)
	if b, err := ourPlaces(good); err != nil || string(b) != string(real) {
		t.Errorf("the shipped file: %v", err)
	}
	changed := filepath.Join(dir, "changed.txt")
	os.WriteFile(changed, append(append([]byte{}, real...), "# a store of someone else's\n"...), 0o644)
	if _, err := ourPlaces(changed); !errors.Is(err, baits.ErrNotOurPlaces) {
		t.Errorf("a changed file: %v, want refused", err)
	}
	if _, err := ourPlaces(filepath.Join(dir, "none.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
}

// Without bait places every bait would look unknown, and making the baits
// on record match the settings would take them all away: nothing is
// planted or taken away, and saying so isn't a reason for setup to fail.
func TestNoPlacesTakesNoBaitAway(t *testing.T) {
	missing := errors.New("the list of bait places (x) is missing")
	placesErr = func() error { return missing }
	t.Cleanup(func() { placesErr = baits.PlacesErr })
	cfg := config.Default()
	cfg.Baits = nil // as a plan without places would have it
	if _, err := plantBaits(cfg, &config.Secrets{}); !errors.Is(err, missing) {
		t.Fatalf("planting without bait places: %v", err)
	}
	if _, err := SyncBaits(cfg); !errors.Is(err, missing) {
		t.Fatalf("`aba bait` without bait places: %v", err)
	}
	if out, err := setupPlants(cfg, &config.Secrets{}); err != nil || out == "" {
		t.Errorf("setup's planting step: %q, %v", out, err)
	}
}
