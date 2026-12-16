package baits

import (
	"encoding/binary"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Finder's "Date Added" (ATTR_CMN_ADDEDTIME): when the file came into its
// folder. A planted bait's would be the moment ABA planted it, whatever its
// other times say (security review 2026-12-14, round 4): it's set with
// them (setTimes).

const fsoptNoFollow = 0x1

// setAdded sets path's Date Added to t (best effort: an older file system
// keeps none).
func setAdded(path string, t time.Time) error {
	al := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_ADDEDTIME}
	ts := unix.NsecToTimespec(t.UnixNano())
	buf := (*[unsafe.Sizeof(ts)]byte)(unsafe.Pointer(&ts))[:]
	return unix.Setattrlist(path, &al, buf, fsoptNoFollow)
}

// dateAdded reads path's Date Added (ok false: none kept).
func dateAdded(path string) (time.Time, bool) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return time.Time{}, false
	}
	al := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_ADDEDTIME}
	// (Packed: a 4-byte length, then the time's seconds and nanoseconds.)
	var buf [4 + 16]byte
	_, _, e := syscall.Syscall6(syscall.SYS_GETATTRLIST, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&al)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fsoptNoFollow, 0)
	if e != 0 || binary.LittleEndian.Uint32(buf[:4]) < uint32(len(buf)) {
		return time.Time{}, false
	}
	return time.Unix(int64(binary.LittleEndian.Uint64(buf[4:12])), int64(binary.LittleEndian.Uint64(buf[12:20]))), true
}
