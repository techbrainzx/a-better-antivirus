package baits

import (
	"os"
	"syscall"
)

// PlainDir: fi (from os.Lstat) is a folder of its own, not a link, junction
// or any other reparse point standing in for one somewhere else.
func PlainDir(fi os.FileInfo) bool {
	if fi == nil || fi.Mode().Type() != os.ModeDir {
		return false
	}
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	return ok && d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}
