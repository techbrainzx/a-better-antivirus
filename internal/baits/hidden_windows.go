package baits

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IsHidden reports whether the file at p has the Hidden attribute. From its
// metadata (os.Lstat): nothing is opened for reading, no audit event, no
// oplock broken.
func IsHidden(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return false, fmt.Errorf("%s: no attributes", p)
	}
	return d.FileAttributes&windows.FILE_ATTRIBUTE_HIDDEN != 0, nil
}

// setHidden gives the bait file p the Hidden attribute, or takes it away,
// the way indexedLikeFolder sets its indexing flag: through a handle opened
// for attributes only (no audit event: the rule doesn't cover them; no
// oplock broken), checked all the way (no junction or link, one name). Its
// times are left as they are (zero in FILE_BASIC_INFO).
func (f *bfs) setHidden(p string, on bool) error {
	dir, name, err := f.parent(p)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dir)
	h, _, err := ntOpen(dir, name, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, false)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	defer windows.CloseHandle(h)
	if err := noRedirect(h, p); err != nil {
		return err
	}
	if !oneName(h) {
		return fmt.Errorf("%s %w (it has another name: a hard link): ABA won't use it", p, ErrRedirect)
	}
	fa, err := attrs(h)
	if err != nil {
		return err
	}
	want := fa.Attributes &^ windows.FILE_ATTRIBUTE_HIDDEN
	if on {
		want |= windows.FILE_ATTRIBUTE_HIDDEN
	}
	if want == fa.Attributes {
		return nil
	}
	bi := fileBasicInfo{FileAttributes: want & settableAttribs}
	if bi.FileAttributes == 0 {
		bi.FileAttributes = windows.FILE_ATTRIBUTE_NORMAL
	}
	return windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)), uint32(unsafe.Sizeof(bi)))
}
