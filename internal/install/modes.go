package install

import (
	"io/fs"
	"os"
	"path/filepath"
)

// publicTree gives the folder at root and everything in it the modes an
// installer gives a program everyone runs: folders, and the files
// isProgram says are programs, 0755; other files 0644. Links are left as
// they are. What made them doesn't matter: the service runs with umask 077
// (whatever it writes is root's alone), and updates are installed by a
// process it started, so what they make is 0700 / 0600 until set here.
func publicTree(root string, isProgram func(rel string) bool) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return nil
		case d.IsDir():
			mode = 0o755
		default:
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			if isProgram(filepath.ToSlash(rel)) {
				mode = 0o755
			}
		}
		return os.Chmod(p, mode)
	})
}
