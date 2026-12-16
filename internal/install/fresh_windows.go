package install

import (
	"errors"
	"fmt"
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

func freshDataDir() (string, error) {
	if st, err := svcctl.Status(); err == nil && st != svcctl.NotInstalled && st != svcctl.Unknown {
		return "", nil // a registered install: an upgrade or a repair
	}
	config.SetFirstInstall(true)
	dir := paths.DataDir()
	check := func() error { return genuineDataDir(dir, appsec.CheckAdminOnly) }
	recheckFresh = check
	redoDataDir = func() error {
		if _, err := config.MoveDataDirAside(); err != nil {
			return err
		}
		return config.ClaimDataDir()
	}
	note := ""
	if _, err := os.Lstat(dir); err == nil {
		if why := check(); why != nil {
			to, err := config.MoveDataDirAside()
			if err != nil {
				return "", fmt.Errorf("ABA's data folder was already there before this install, and ABA can't tell it made it (%v); it couldn't be moved aside: %w", why, err)
			}
			if to != "" {
				note = "ABA's data folder was already there before this install, and ABA couldn't tell it was its own: it was moved aside to " + to +
					" (nothing in it was used), and ABA starts with its default settings."
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s: %w", dir, err)
	}
	// Made at once (owned by the Administrators group, nobody else may
	// change it), before setup asks anything.
	if err := config.ClaimDataDir(); err != nil {
		return "", err
	}
	return note, nil
}
