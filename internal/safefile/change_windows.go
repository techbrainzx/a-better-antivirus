package safefile

// Changes ABA makes as SYSTEM in a person's own folders (Startup's Delete
// and Put back: their Startup folder). Whoever owns a folder can swap it,
// or one on the way, for a junction between ABA's look and its change: a
// deletion by name would then delete, and a write would write, wherever
// the junction leads (ABA's own files, all users' Startup folder). So the
// folder is reached from its drive's root one part at a time, relative to
// the one before, following no link (see walkOpen); a link on the way
// stops the change. The file itself is opened relative to that folder:
// a link there is deleted as a link, and a write goes to a new file made
// beside it and renamed over it.

import (
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrLinked: a folder on the way to the file is a link (a junction).
var ErrLinked = errors.New("a folder on the way is a link: ABA doesn't follow it")

// openDirNoLinks opens folder dir for changes in it (make: missing
// folders on the way are made).
func openDirNoLinks(dir string, make bool) (windows.Handle, error) {
	root, rest, ok := split(dir)
	if !ok {
		return 0, errors.New(dir + " isn't a plain path on a drive")
	}
	cur, err := rootOf(root)
	if err != nil {
		return 0, err
	}
	for _, part := range strings.Split(rest, `\`) {
		next, err := ntOpenOpts(cur, part, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE, windows.FILE_DIRECTORY_FILE)
		if make && (errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)) {
			next, err = ntCreateIn(cur, part, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE,
				windows.FILE_DIRECTORY_FILE, windows.FILE_OPEN_IF, windows.FILE_ATTRIBUTE_NORMAL)
		}
		windows.CloseHandle(cur)
		if err != nil {
			return 0, err
		}
		if tag := tagOf(next); tag != 0 && !placeholderTag(tag) && linkTag(tag) {
			windows.CloseHandle(next)
			return 0, ErrLinked
		}
		cur = next
	}
	return cur, nil
}

// ntCreateIn is NtCreateFile of name in dir with a disposition of its own,
// following no link (as ntOpenOpts).
func ntCreateIn(dir windows.Handle, name string, access, opts, disposition, attrs uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	q := sqos
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: dir,
		ObjectName:    us,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		SecurityQoS:   &q,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, attrs,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,
		opts|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return 0, err
	}
	return h, nil
}

func notFound(err error) bool {
	return errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// deleteIn deletes name in dir (a link: the link itself). Not there is no
// error.
func deleteIn(dir windows.Handle, name string) error {
	h, err := ntCreateIn(dir, name, windows.DELETE|windows.FILE_READ_ATTRIBUTES, windows.FILE_NON_DIRECTORY_FILE, windows.FILE_OPEN, 0)
	if notFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	// A read-only file (a Startup shortcut someone marked read-only) is
	// deleted too: the person asked for it gone, and a plain deletion
	// would only say "Access is denied."
	ex := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&ex)), 4); err == nil {
		return nil
	}
	del := byte(1) // FILE_DISPOSITION_INFO (older Windows, volumes without it)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1)
}

// Remove deletes the file at path (a link itself, never what it points
// to), reached without following any link on the way. Not there is no
// error.
func Remove(path string) error {
	d, err := openDirNoLinks(filepath.Dir(path), false)
	if notFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(d)
	return deleteIn(d, filepath.Base(path))
}

// Replace makes the file at path hold data: a new file, made beside it in
// its folder (reached as Remove reaches it; missing folders are made), is
// renamed over it.
func Replace(path string, data []byte) error {
	d, err := openDirNoLinks(filepath.Dir(path), true)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(d)
	name := filepath.Base(path)
	if name == "" || strings.ContainsAny(name, `\/:`) {
		return errors.New(path + " isn't a file")
	}
	tmp := name + ".aba-tmp"
	if err := deleteIn(d, tmp); err != nil {
		return err
	}
	h, err := ntCreateIn(d, tmp, windows.GENERIC_WRITE|windows.DELETE, windows.FILE_NON_DIRECTORY_FILE, windows.FILE_CREATE, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	fail := func(err error) error {
		del := byte(1)
		windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1)
		return err
	}
	for rest := data; len(rest) > 0; {
		var n uint32
		if err := windows.WriteFile(h, rest, &n, nil); err != nil {
			return fail(err)
		}
		if n == 0 {
			return fail(errors.New("nothing written"))
		}
		rest = rest[n:]
	}
	// Renamed within its own folder: a plain name, no root (the handle's
	// folder, reached above).
	u, err := windows.UTF16FromString(name)
	if err != nil {
		return fail(err)
	}
	type renameInfo struct {
		Replace uint32
		Root    windows.Handle
		Len     uint32
		Name    [1]uint16
	}
	var ri renameInfo
	n := len(u) - 1 // (without the closing 0)
	buf := make([]uint64, (int(unsafe.Offsetof(ri.Name))+2*len(u)+7)/8+1)
	p := (*renameInfo)(unsafe.Pointer(&buf[0]))
	p.Replace = 1
	p.Len = uint32(2 * n)
	copy(unsafe.Slice(&p.Name[0], len(u)), u)
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(h, &iosb, (*byte)(unsafe.Pointer(p)), uint32(int(unsafe.Offsetof(ri.Name))+2*n), windows.FileRenameInformation); err != nil {
		return fail(err)
	}
	return nil
}
