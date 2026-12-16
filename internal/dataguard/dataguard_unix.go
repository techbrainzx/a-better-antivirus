//go:build !windows

package dataguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// On a Mac or Linux the data folder and everything in it belong to root,
// and only root may change them (config.lockDir). Only root can change
// that, so it's rarer than on Windows (someone ran `sudo chown -R` or
// `sudo chmod -R` on it), but the guard is the same: look, take away what
// others were given, check the settings.

func heal() (Folder, error) {
	f, err := scan(paths.DataDir(), true)
	if err != nil {
		return f, err
	}
	if f.Changed() {
		if err := config.LockDataDir(); err != nil {
			return f, err
		}
	}
	return f, nil
}

// scan walks dir (never following a link) and lists what isn't root's or
// may be changed by others; remove: take out the links (none are ABA's).
func scan(dir string, remove bool) (Folder, error) {
	var f Folder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p != dir && errors.Is(err, fs.ErrNotExist) {
				return nil // a file disappeared during the walk
			}
			return err
		}
		f.Checked++
		if f.Checked > 100000 {
			return fmt.Errorf("%s holds too many files", dir)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if p == dir {
				return fmt.Errorf("%s is a link", dir)
			}
			if remove {
				if err := os.Remove(p); err != nil {
					return err
				}
			}
			f.Removed = append(f.Removed, p)
			return nil
		}
		if p == dir && !d.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			if p != dir && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			f.Foreign = append(f.Foreign, p)
		} else if fi.Mode().Perm()&0o022 != 0 {
			f.Opened = append(f.Opened, p)
		}
		return nil
	})
	return f, err
}

func touched(f Folder, p string) bool {
	for _, l := range [][]string{f.Opened, f.Foreign, f.Removed} {
		for _, q := range l {
			if q == p || paths.Under(p, q) {
				return true
			}
		}
	}
	return false
}

// check looks at the folder and what's right in it.
func check() error {
	return checkDir(paths.DataDir())
}

func checkDir(dir string) error {
	look := func(p string) error {
		fi, err := os.Lstat(p)
		if err != nil {
			if p != dir && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: is a link", p)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return fmt.Errorf("%s: owned by uid %d", p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s: may be changed by others (%v)", p, fi.Mode().Perm())
		}
		return nil
	}
	if err := look(dir); err != nil {
		return err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for i, e := range ents {
		if i > 256 {
			break
		}
		if err := look(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}
