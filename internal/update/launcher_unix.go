//go:build linux || darwin

package update

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The desktop app on macOS and Linux (docs/app-unix.md): a release file of
// its own (aba-app_<tag>_<os>_<arch>), in the same signed checksum list as
// the program.

func installedApp() string            { return paths.InstalledApp() }
func appIsWanted() bool               { return install.AppWanted() }
func installAppFile(src string) error { return install.InstallApp(src) }

func init() {
	// Put back as a whole (on macOS the bundle is made around it again).
	appRestore = install.InstallApp
}
