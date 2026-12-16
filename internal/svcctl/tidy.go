package svcctl

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// leftover is a file an older version kept in the program's folder that
// lives elsewhere now: it moves to dst when dst is missing and the file is
// the one this version ships (SHA-256 sum); otherwise it's dropped (the
// service fetches its own checked copy).
type leftover struct{ name, dst, sum string }

// tidyProgramDir leaves only the program keep in dir. On macOS dir is the
// service bundle's Contents/MacOS, where anything that isn't signed code
// makes `codesign --sign` fail, and with it every start of the service.
// v0.12.x kept its list of mining pools there (the list was
// InstallDir), and `sudo aba update` from v0.12.3 (its own update.Apply)
// still puts the new release's list there; an interrupted install can leave
// a temporary copy (<name>.new-…), an old program (famsvc.old-…) or the
// first version's second copy ("aba"). It says what it did.
func tidyProgramDir(dir, keep string, moves []leftover) (done []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if name == keep || e.IsDir() {
			continue
		}
		p := filepath.Join(dir, name)
		if mv, ok := movable(p, name, moves); ok {
			if rerr := os.Rename(p, mv); rerr == nil {
				os.Chmod(mv, 0o600) // (root's alone, as install.WriteList makes it)
				done = append(done, "moved "+name+" to "+mv)
				continue
			}
		}
		if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
			continue
		}
		done = append(done, "removed "+name)
	}
	return done, err
}

// movable: where the file at p goes, if it's a leftover worth keeping.
func movable(p, name string, moves []leftover) (string, bool) {
	for _, m := range moves {
		if m.name != name || m.dst == "" {
			continue
		}
		if _, err := os.Lstat(m.dst); !errors.Is(err, fs.ErrNotExist) {
			return "", false // (one there already: this version's, or the service's own)
		}
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			return "", false
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", false
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != m.sum {
			return "", false
		}
		return m.dst, true
	}
	return "", false
}
