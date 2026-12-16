package baits

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// PlacesFile is the installed bait places file: in ABA's support folder,
// which only root can change. (Not inside the program's bundle: a file added
// there would break the bundle's signature.)
func PlacesFile() string { return filepath.Join(paths.SupportDir(), PlacesFileName) }

// PackagedPlaces: macOS's package puts the file where ABA reads it
// (PlacesFile).
func PackagedPlaces() []string { return nil }
