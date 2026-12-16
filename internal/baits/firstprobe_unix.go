//go:build !windows

package baits

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// asProbe runs a first-in-line probe in dir with the person's own file
// rights (see asPerson), never root's.
func asProbe(u config.UserInfo, dir string, fn func() error) error {
	var err error
	if perr := asPerson(u, dir, func() { err = fn() }); perr != nil {
		return perr
	}
	return err
}
