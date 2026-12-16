package baits

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// CleanRecent deletes Recent-files shortcuts (.lnk) that point at baits.
// Windows adds a shortcut when you open a file, and apps like Copilot read
// "recent files": that's exactly how the Copilot false alarm happened.
//
// The service runs this as SYSTEM in a folder the person (and any program
// running as them) can change, so it goes through bfs: the Recent folder is
// opened part by part from the person's profile, never through a junction or
// link; each shortcut is opened relative to that folder's handle, as itself
// (a junction, link or hard link with a shortcut's name is left alone), read
// and deleted through that same handle. A folder swapped or an object-manager
// link planted meanwhile can't send the delete anywhere else.
func CleanRecent(u config.UserInfo, baitPaths map[string]string) (removed []string) {
	return recentToBaits(u, baitPaths, true)
}

// RecentToBaits lists the Recent-files shortcuts that point at baits,
// without changing anything (doctor's check), the same careful way.
func RecentToBaits(u config.UserInfo, baitPaths map[string]string) []string {
	return recentToBaits(u, baitPaths, false)
}

// maxLnk: a Recent-files shortcut is a few KB; anything bigger isn't one.
const maxLnk = 256 << 10

func recentToBaits(u config.UserInfo, baitPaths map[string]string, remove bool) (hits []string) {
	if u.RoamingAppData == "" || len(baitPaths) == 0 {
		return nil
	}
	want := map[string]bool{}
	for p := range baitPaths {
		want[paths.Key(p)] = true
	}
	f := newFS(u)
	dir := filepath.Join(u.RoamingAppData, `Microsoft\Windows\Recent`)
	dh, _, err := f.open(dir, windows.FILE_LIST_DIRECTORY, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(dh)
	names, err := listDir(dh)
	if err != nil {
		return nil
	}
	for _, e := range names {
		if e.attrs&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
			!strings.EqualFold(filepath.Ext(e.name), ".lnk") || paths.WinName(e.name) != nil {
			continue
		}
		p := dir + `\` + e.name
		if lnkToBait(dh, e.name, want, remove) {
			hits = append(hits, p)
		}
	}
	return hits
}

// lnkToBait opens shortcut name in folder dh as itself and, if it points at
// a bait, deletes it (when remove) through the same handle.
func lnkToBait(dh windows.Handle, name string, want map[string]bool, remove bool) bool {
	// First look without asking for its contents: a hard link to a bait with
	// a shortcut's name must not be read (that's what a bait read is).
	h0, _, err := ntOpen(dh, name, 0, windows.FILE_OPEN, windows.FILE_NON_DIRECTORY_FILE, false)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h0)
	if !plainFile(h0) {
		return false
	}
	access := uint32(windows.FILE_READ_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	if remove {
		access |= windows.DELETE
	}
	// Reopened from that very handle, not by name: it can only be the file
	// just checked, whatever was renamed or linked meanwhile.
	h, err := reopen(h0, access)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	if !plainFile(h) {
		return false
	}
	b, err := readHandle(h, maxLnk)
	if err != nil || !want[paths.Key(LnkTarget(b))] || LnkTarget(b) == "" {
		return false
	}
	if !remove {
		return true
	}
	return deleteOnHandle(h) == nil
}

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// reopen opens the file h is open on again, with access (synchronous I/O,
// sharing everything, as itself if it's a reparse point).
func reopen(h windows.Handle, access uint32) (windows.Handle, error) {
	r, _, err := procReOpenFile.Call(uintptr(h), uintptr(access), uintptr(shareAll), uintptr(windows.FILE_FLAG_OPEN_REPARSE_POINT))
	if windows.Handle(r) == windows.InvalidHandle {
		return 0, err
	}
	return windows.Handle(r), nil
}

// plainFile: h is a file reached as itself, not a junction or link, with no
// other name.
func plainFile(h windows.Handle) bool {
	t, err := attrs(h)
	if err != nil || t.Attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return false
	}
	return oneName(h)
}

// readHandle reads at most max bytes of h from its start.
func readHandle(h windows.Handle, max int) ([]byte, error) {
	var b []byte
	buf := make([]byte, 16<<10)
	for len(b) <= max {
		var n uint32
		err := windows.ReadFile(h, buf, &n, nil)
		b = append(b, buf[:n]...)
		if errors.Is(err, windows.ERROR_HANDLE_EOF) || err == nil && n == 0 {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if len(b) > max {
		return nil, errors.New("too big")
	}
	return b, nil
}

type dirEntry struct {
	name  string
	attrs uint32
}

// listDir lists the folder open as h (FILE_LIST_DIRECTORY) through its
// handle, not its path.
func listDir(h windows.Handle) ([]dirEntry, error) {
	var out []dirEntry
	buf := make([]uint64, 8<<10) // 64 KiB, 8-byte aligned
	class := uint32(windows.FileFullDirectoryRestartInfo)
	for {
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*8)
		err := windows.GetFileInformationByHandleEx(h, class, &raw[0], uint32(len(raw)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		class = windows.FileFullDirectoryInfo
		out = append(out, parseFullDirInfo(raw)...)
	}
}

// parseFullDirInfo reads FILE_FULL_DIR_INFO records (NextEntryOffset at 0,
// FileAttributes at 56, FileNameLength at 60, FileName at 68).
func parseFullDirInfo(b []byte) []dirEntry {
	var out []dirEntry
	le := binary.LittleEndian
	for off := 0; off+68 <= len(b); {
		next := int(le.Uint32(b[off:]))
		attr := le.Uint32(b[off+56:])
		n := int(le.Uint32(b[off+60:]))
		if off+68+n > len(b) || n%2 != 0 {
			break
		}
		u := make([]uint16, n/2)
		for i := range u {
			u[i] = le.Uint16(b[off+68+2*i:])
		}
		if name := string(utf16.Decode(u)); name != "." && name != ".." {
			out = append(out, dirEntry{name: name, attrs: attr})
		}
		if next == 0 {
			break
		}
		off += next
	}
	return out
}
