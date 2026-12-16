package procinfo

// What the kernel says about the code a process runs (csops(2), the call
// the Security framework makes for a running program): its fingerprint
// (CDHash), whether it still matches its signature, its team and
// identifier. About the code running, whatever file is at its name now.

import (
	"encoding/binary"
	"encoding/hex"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// RunningCode is what the kernel says about a process's code.
type RunningCode struct {
	Known             bool   // the kernel answered, for this very process
	CDHash            string // hex, lower case ("" none: unsigned)
	Flags             uint32 // CS_* flags
	Platform          bool   // part of macOS
	TeamID, SigningID string
}

// csops operations (xnu bsd/sys/codesign.h).
const (
	csOpsStatus   = 0
	csOpsCDHash   = 5
	csOpsIdentity = 11
	csOpsTeamID   = 14

	csPlatformBinary = 0x04000000
	cdhashLen        = 20 // CS_CDHASH_LEN
)

var csops = func(pid uint32, op int, buf []byte) error {
	_, _, e := syscall.Syscall6(unix.SYS_CSOPS, uintptr(pid), uintptr(op), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

// CodeOf is what the kernel says about pid's code, if pid is still the
// process that started at createTime (CreateTime's unit; 0: not checked):
// asked while it runs, or else as the watcher reported it (Recent).
func CodeOf(pid uint32, createTime int64) RunningCode {
	if pid > 0 {
		if ct, err := CreateTime(pid); err == nil && (createTime == 0 || ct == createTime) {
			c := liveCode(pid)
			// (Still the same process: its number wasn't given to another
			// while it was asked.)
			if ct2, err := CreateTime(pid); c.Known && err == nil && ct2 == ct {
				return c
			}
		}
	}
	if r, ok := Recent(pid); ok && r.Signing && (createTime == 0 || r.Start == createTime) {
		return RunningCode{Known: true, CDHash: r.CDHash, Flags: r.CSFlags, Platform: r.Platform, TeamID: r.TeamID, SigningID: r.SignID}
	}
	return RunningCode{}
}

func liveCode(pid uint32) RunningCode {
	var c RunningCode
	st := make([]byte, 4)
	if csops(pid, csOpsStatus, st) != nil {
		return c
	}
	c.Known = true
	c.Flags = binary.LittleEndian.Uint32(st)
	c.Platform = c.Flags&csPlatformBinary != 0
	h := make([]byte, cdhashLen)
	if csops(pid, csOpsCDHash, h) == nil {
		c.CDHash = hex.EncodeToString(h)
	}
	c.TeamID = csString(pid, csOpsTeamID, 8+64+1)
	c.SigningID = csString(pid, csOpsIdentity, 8+1024)
	return c
}

// csString is a string csops gives: after an 8-byte header (a blob's magic
// and length, big-endian), NUL-terminated.
func csString(pid uint32, op, size int) string {
	b := make([]byte, size)
	if csops(pid, op, b) != nil {
		return ""
	}
	return parseCSString(b)
}

func parseCSString(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	n := int(binary.BigEndian.Uint32(b[4:8])) - 8 // (the length counts the header and the NUL)
	b = b[8:]
	if n > 0 && n <= len(b) {
		b = b[:n]
	}
	return cstring(b)
}
