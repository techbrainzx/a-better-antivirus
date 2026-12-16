package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

// The bait places (baits.PlacesFile): where baits go and where the real
// apps keep their secrets, a data file next to the program. Without it
// (an update from a version from before it, a broken install) the service
// still watches what's planted, from the record of what was planted, and
// plants, moves and takes away nothing (see baits.PlacesErr). It fetches
// its own release's copy, checked against the release's signed checksum
// list and the SHA-256 in the program (baits.CheckPlaces).

// placesFetchWait is how long the service waits, as it starts, for the
// bait places it doesn't have: a moment, so that a start without them is
// a start with them whenever the update site answers.
const placesFetchWait = 30 * time.Second

// placesFetching: one fetch at a time.
var placesFetching atomic.Bool

// placesAtStart fetches the bait places if they're missing, before
// anything in the service has read them: they're put in use at once.
func (s *server) placesAtStart() {
	s.lockLists()
	if baits.PlacesLoaded() {
		return
	}
	s.log.Printf("bait places: %v; fetching this version's", baits.PlacesErr())
	if !update.Updatable(Version) {
		s.log.Printf("bait places: %s isn't a published version: nothing to fetch (reinstall ABA)", Version)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), placesFetchWait)
	defer cancel()
	if err := fetchPlaces(ctx); err != nil {
		s.log.Printf("bait places: not fetched (%v); trying again within the hour", err)
		return
	}
	if err := baits.LoadPlaces(); err != nil {
		s.log.Printf("bait places: fetched, but %v", err)
		return
	}
	s.log.Printf("bait places: fetched and in use (%d kinds of bait)", len(baits.Catalog))
}

// placesCheck tries again, at most once an hour, while there are none. Once
// fetched they're put in use by starting the service again: the service
// reads them only as it starts (see baits.LoadPlaces).
func (s *server) placesCheck() {
	if baits.PlacesLoaded() || !update.Updatable(Version) || !s.once("bait-places-fetch", time.Hour) || !placesFetching.CompareAndSwap(false, true) {
		return
	}
	go s.safe("bait places", func() {
		defer placesFetching.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := fetchPlaces(ctx); err != nil {
			s.log.Printf("bait places: not fetched (%v); trying again within the hour", err)
			return
		}
		s.log.Printf("bait places: fetched; starting the service again to put them in use")
		// It must outlive this service, which it stops: detached, the way
		// an update hands over (updater.go).
		cmd := exec.Command(s.cliExe, "service", "restart")
		detach(cmd)
		if err := cmd.Start(); err != nil {
			s.log.Printf("bait places: starting the service again: %v (they're used from its next start)", err)
			return
		}
		s.registerOwn(cmd.Process)
		cmd.Process.Release()
	})
}

// fetchPlaces downloads this version's bait places, checks them, and
// installs them where ABA reads them (only administrators can write there).
func fetchPlaces(ctx context.Context) error {
	b, err := update.Places(ctx, Version)
	if err != nil {
		return err
	}
	if _, err := baits.CheckPlaces(b); err != nil {
		return err
	}
	return install.WriteList(baits.PlacesFile(), b)
}

// lockLists closes every copy of ABA's lists on this computer to all but
// the service and administrators (install.LockLists), and the ones an
// update brought along with it (update.Dir): an install from before they
// were closed gets them closed as its service starts.
func (s *server) lockLists() {
	errs := install.LockLists()
	for _, pat := range []string{"*.places.txt", "*.pools.txt"} {
		found, _ := filepath.Glob(filepath.Join(update.Dir(), pat))
		for _, p := range found {
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				if err := config.AdminOnly(p); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	for _, err := range errs {
		s.log.Printf("lists: a copy couldn't be closed to everyone but ABA: %v", err)
	}
}

// placesHealth says, in the status, that there are no bait places.
func placesHealth(add func(name string, ok bool, detail string, lasting ...string)) {
	if err := baits.PlacesErr(); err != nil {
		add("Bait places", false, err.Error()+": nothing is planted or taken away until ABA has them (it fetches them itself; `sudo aba install` puts them back)")
	}
}
