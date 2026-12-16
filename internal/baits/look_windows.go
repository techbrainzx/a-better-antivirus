package baits

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// lookAt is the file at path's entry in its folder (FindFirstFile): its
// size, its last write time and whether it's a plain file, as os.Lstat
// says them (a link, a junction or a folder isn't a plain file; a OneDrive
// placeholder is), without opening the file (see look.go). A name with a
// wildcard in it is no file's (Windows forbids them in names).
func lookAt(path string) (fileLook, error) {
	if strings.ContainsAny(strings.TrimPrefix(path, `\\?\`), "*?") {
		return fileLook{}, &os.PathError{Op: "FindFirstFile", Path: path, Err: windows.ERROR_INVALID_NAME}
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fileLook{}, &os.PathError{Op: "FindFirstFile", Path: path, Err: err}
	}
	var d windows.Win32finddata
	h, err := windows.FindFirstFile(p, &d)
	if err != nil {
		return fileLook{}, &os.PathError{Op: "FindFirstFile", Path: path, Err: err}
	}
	windows.FindClose(h)
	const nameSurrogate = 0x20000000 // (a link's or a junction's reparse tag: IsReparseTagNameSurrogate)
	link := d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && d.Reserved0&nameSurrogate != 0
	dir := d.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	dev := d.FileAttributes&windows.FILE_ATTRIBUTE_DEVICE != 0
	return fileLook{
		size:    int64(d.FileSizeHigh)<<32 | int64(d.FileSizeLow),
		mod:     time.Unix(0, d.LastWriteTime.Nanoseconds()),
		regular: !link && !dir && !dev,
	}, nil
}
