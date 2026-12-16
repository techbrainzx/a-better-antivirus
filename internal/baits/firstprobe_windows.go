package baits

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// asProbe runs a first-in-line probe in dir while the folder is held as
// itself (see HoldDir): never through a link someone put in its place.
func asProbe(u config.UserInfo, dir string, fn func() error) error {
	return OnHeldDir(u, dir, func(string) error { return fn() })
}
