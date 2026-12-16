package baits

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// PackagedPlaces is where the .deb and .rpm put the bait places, next to
// the app (paths.PackagedApp): `aba install` copies them into the program
// folder (PlacesFile), and the packaged `aba` reads them there until then.
func PackagedPlaces() []string {
	return []string{filepath.Join(filepath.Dir(paths.PackagedApp()), PlacesFileName)}
}
