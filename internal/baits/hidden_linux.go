package baits

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// IsHidden reports whether the file at p is hidden: Linux has no hidden flag,
// so whether its name is in the ".hidden" list of its folder (see hidden.go).
// The bait itself is only looked at (os.Lstat), never opened; the list is
// an ordinary file of the person's.
func IsHidden(p string) (bool, error) {
	if _, err := os.Lstat(p); err != nil {
		return false, err
	}
	list, err := readHiddenList(filepath.Dir(p))
	if err != nil {
		return false, err
	}
	return hiddenListHas(list, filepath.Base(p)), nil
}

// readHiddenList reads the ".hidden" file of dir ("" if there's none): only
// an ordinary file, at most maxHiddenList.
func readHiddenList(dir string) (string, error) {
	hp := filepath.Join(dir, ".hidden")
	fi, err := os.Lstat(hp)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s isn't an ordinary file: ABA leaves it alone", hp)
	}
	if fi.Size() > maxHiddenList {
		return "", fmt.Errorf("%s is too big to be a list of names: ABA leaves it alone", hp)
	}
	f, err := paths.OpenRegular(hp)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHiddenList+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxHiddenList {
		return "", fmt.Errorf("%s is too big to be a list of names: ABA leaves it alone", hp)
	}
	return string(b), nil
}

// setHidden puts bait file p's name on its folder's ".hidden" list, or
// takes it off. Run with the person's own rights (see asPerson), so the list
// is theirs and a link swapped in leads nowhere they couldn't write anyway.
// The other names on it stay as they are; a list left with nothing on it
// that ABA would have made is removed. The bait itself isn't touched.
func (*bfs) setHidden(p string, on bool) error {
	dir, name := filepath.Dir(p), filepath.Base(p)
	list, err := readHiddenList(dir)
	if err != nil {
		return err
	}
	next := hiddenListRemove(list, name)
	if on {
		next = hiddenListAdd(list, name)
	}
	if next == list {
		return nil
	}
	hp := filepath.Join(dir, ".hidden")
	if strings.TrimSpace(next) == "" {
		if err := os.Remove(hp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	// Rewritten in place (not a new file renamed over it: the folder
	// watchers see renames), never through a link.
	f, err := os.OpenFile(hp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return fmt.Errorf("%s isn't an ordinary file: ABA leaves it alone", hp)
	}
	_, err = f.WriteString(next)
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}
