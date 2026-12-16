package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func FreshDataDir() (string, error) { return freshDataDir() }

// settingsNames are what's read as settings in the data folder.
var settingsNames = []string{"config.json", "state.json", "secrets.json", "seal", "whats-new.json", "welcome-tour.json", "page-marks.json"}

// genuineDataDir says why dir isn't shown to be an earlier ABA's (nil: it
// is): check must pass for dir and each of settingsNames that's there, and
// for everything in the seal's folders (the timed trust is in it).
func genuineDataDir(dir string, check func(string) error) error {
	if err := check(dir); err != nil {
		return err
	}
	for _, n := range settingsNames {
		p := filepath.Join(dir, n)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := check(p); err != nil {
			return err
		}
	}
	return checkTree(filepath.Join(dir, "seal"), check, 0)
}

// checkTree runs check on what's in folder p, and below (p itself is the
// caller's), not following links (check refuses those).
func checkTree(p string, check func(string) error, depth int) error {
	if depth > 4 {
		return fmt.Errorf("%s: too many folders deep", p)
	}
	ents, err := os.ReadDir(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		c := filepath.Join(p, e.Name())
		if err := check(c); err != nil {
			return err
		}
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 && e.Type()&os.ModeIrregular == 0 {
			if err := checkTree(c, check, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// A first install checks the data folder once more right before it reads
// the settings to keep ("Saving your settings"): what was there when setup
// began isn't trusted to be what's there now. Set by freshDataDir on a
// first install (nil otherwise).
var (
	// recheckFresh says why the data folder can't be shown to be ABA's
	// now (nil: it can).
	recheckFresh func() error
	// redoDataDir moves a folder that failed recheckFresh aside and makes
	// a new, private one.
	redoDataDir func() error
	// beforeSettings runs right before the check (tests change the folder
	// there).
	beforeSettings = func() {}
)

// settingsToKeep is the settings setup starts from: the current ones, or
// none (config.ErrNotInstalled: ABA's defaults) when a first install finds
// the data folder isn't ABA's any more.
func settingsToKeep() (*config.Config, error) {
	beforeSettings()
	if recheckFresh != nil {
		if why := recheckFresh(); why != nil {
			if redoDataDir != nil {
				if err := redoDataDir(); err != nil {
					return nil, fmt.Errorf("ABA's data folder changed during setup (%v), and couldn't be moved aside: %w", why, err)
				}
			}
			return nil, config.ErrNotInstalled
		}
	}
	return config.LoadConfig()
}
