package baits

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// IsHidden reports whether the file at p has macOS's hidden flag (UF_HIDDEN).
// From its metadata (os.Lstat): never opened.
func IsHidden(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("%s: no flags", p)
	}
	return st.Flags&unix.UF_HIDDEN != 0, nil
}

// setHidden sets or clears the hidden flag of bait file p (`chflags hidden`
// / `chflags nohidden`). Run with the person's own rights (see asPerson),
// like everything else ABA does in their folders: a link swapped in leads
// nowhere they couldn't change anyway. The file isn't opened; its
// modification time stays as it is.
func (*bfs) setHidden(p string, on bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s %w", p, ErrRedirect)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no flags", p)
	}
	want := st.Flags &^ unix.UF_HIDDEN
	if on {
		want |= unix.UF_HIDDEN
	}
	if want == st.Flags {
		return nil
	}
	defer ownChange(p)()
	if err := unix.Chflags(p, int(want)); err != nil {
		return &os.PathError{Op: "chflags", Path: p, Err: err}
	}
	return nil
}
