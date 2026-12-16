package procinfo

// Keeping what a program from a folder marked untrusted starts offline, on
// Windows (see package untrusted and netguard's KeepTagOffline): the
// program's access token gets a mark of ABA's (a security attribute, the
// kind Windows itself puts on a packaged app's token), and the firewall
// filter blocks any connection made with a token that carries it. Windows
// copies a token, marks and all, into every process the program starts,
// as it creates it: a system tool it runs (curl, PowerShell) is born
// offline, before its first instruction, with no race for ABA to win.

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OfflineMark is the name of the mark (its value says which folder).
const OfflineMark = "ABA_UNTRUSTED"

var procNtSetInformationToken = ntdll.NewProc("NtSetInformationToken")

const (
	tokenSecurityAttributes = 39 // TOKEN_INFORMATION_CLASS
	attrTypeString          = 3  // TOKEN_SECURITY_ATTRIBUTE_TYPE_STRING
	attrOpAdd               = 2  // TOKEN_SECURITY_ATTRIBUTE_OPERATION_ADD
	attrOpReplace           = 4  // TOKEN_SECURITY_ATTRIBUTE_OPERATION_REPLACE
	attrOpDelete            = 3  // TOKEN_SECURITY_ATTRIBUTE_OPERATION_DELETE
)

type unicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

type tokenSecurityAttributeV1 struct {
	Name       unicodeString
	ValueType  uint16
	Reserved   uint16
	Flags      uint32
	ValueCount uint32
	Values     unsafe.Pointer
}

type tokenSecurityAttributesInformation struct {
	Version        uint16
	Reserved       uint16
	AttributeCount uint32
	Attribute      *tokenSecurityAttributeV1
}

type tokenSecurityAttributesAndOperation struct {
	Attributes *tokenSecurityAttributesInformation
	Operations *uint32
}

func ustr(s string) (unicodeString, []uint16) {
	u := windows.StringToUTF16(s)
	n := uint16(2 * (len(u) - 1))
	return unicodeString{Length: n, MaximumLength: n + 2, Buffer: &u[0]}, u
}

// setMark changes pid's token's mark: op add (or replace) with value, or
// delete.
func setMark(pid uint32, value string, op uint32) error {
	return setNamedMark(pid, OfflineMark, value, op)
}

// setNamedMark is setMark for the mark named mark.
func setNamedMark(pid uint32, mark, value string, op uint32) error {
	if pid == 0 || pid == 4 || pid == uint32(windows.GetCurrentProcessId()) {
		return fmt.Errorf("refusing to mark pid %d", pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	name, nb := ustr(mark)
	val, vb := ustr(value)
	attr := tokenSecurityAttributeV1{Name: name, ValueType: attrTypeString, ValueCount: 1, Values: unsafe.Pointer(&val)}
	if op == attrOpDelete {
		attr.ValueCount, attr.Values = 0, nil
	}
	info := tokenSecurityAttributesInformation{Version: 1, AttributeCount: 1, Attribute: &attr}
	ops := op
	all := tokenSecurityAttributesAndOperation{Attributes: &info, Operations: &ops}
	r, _, _ := procNtSetInformationToken.Call(uintptr(tok), tokenSecurityAttributes, uintptr(unsafe.Pointer(&all)), unsafe.Sizeof(all))
	runtime.KeepAlive(nb)
	runtime.KeepAlive(vb)
	runtime.KeepAlive(&attr)
	runtime.KeepAlive(&info)
	runtime.KeepAlive(&ops)
	if r != 0 {
		return ntError(r)
	}
	return nil
}

type ntStatus uint32

func (s ntStatus) Error() string { return fmt.Sprintf("NTSTATUS 0x%08X", uint32(s)) }

func ntError(r uintptr) error { return ntStatus(uint32(r)) }

// MarkOffline puts ABA's offline mark, with value (which folder), on pid's
// token: from now on what pid starts carries it from its first instant,
// and the firewall's filter for value blocks all of them (pid itself too)
// while it's in place. Needs the service's rights (SYSTEM).
func MarkOffline(pid uint32, value string) error {
	if v, ok := OfflineMarkOf(pid); ok {
		if v == value {
			return nil
		}
		return setMark(pid, value, attrOpReplace)
	}
	err := setMark(pid, value, attrOpAdd)
	if err != nil {
		// (Another marker raced it there.)
		if v, ok := OfflineMarkOf(pid); ok && v == value {
			return nil
		}
	}
	return err
}

// UnmarkOffline takes the mark off pid's token (what it started keeps its
// own copy).
func UnmarkOffline(pid uint32) error {
	if _, ok := OfflineMarkOf(pid); !ok {
		return nil
	}
	return setMark(pid, "", attrOpDelete)
}

// OfflineMarkOf is the value of ABA's offline mark on pid's token, if it
// has one (inherited from what started it, or put there).
func OfflineMarkOf(pid uint32) (string, bool) { return namedMarkOf(pid, OfflineMark) }

// namedMarkOf is the value of ABA's mark named mark on pid's token.
func namedMarkOf(pid uint32, mark string) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", false
	}
	defer tok.Close()
	return markOf(tok, mark)
}

func markOf(tok windows.Token, mark string) (string, bool) {
	n := uint32(4096)
	var buf []uint64
	for i := 0; i < 4; i++ {
		buf = make([]uint64, (n+7)/8)
		err := windows.GetTokenInformation(tok, tokenSecurityAttributes, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && !errors.Is(err, windows.ERROR_BAD_LENGTH) {
			return "", false
		}
		if i == 3 {
			return "", false
		}
	}
	info := (*tokenSecurityAttributesInformation)(unsafe.Pointer(&buf[0]))
	if info.Version != 1 || info.AttributeCount == 0 || info.Attribute == nil || info.AttributeCount > 1024 {
		return "", false
	}
	attrs := unsafe.Slice(info.Attribute, info.AttributeCount)
	for _, a := range attrs {
		if a.Name.Buffer == nil {
			continue
		}
		name := windows.UTF16ToString(unsafe.Slice(a.Name.Buffer, a.Name.Length/2))
		if !equalFoldASCII(name, mark) {
			continue
		}
		if a.ValueType != attrTypeString || a.ValueCount == 0 || a.Values == nil {
			return "", true
		}
		v := (*unicodeString)(a.Values)
		if v.Buffer == nil {
			return "", true
		}
		return windows.UTF16ToString(unsafe.Slice(v.Buffer, v.Length/2)), true
	}
	runtime.KeepAlive(buf)
	return "", false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'a' <= x && x <= 'z' {
			x -= 'a' - 'A'
		}
		if 'a' <= y && y <= 'z' {
			y -= 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// CaughtMark is the mark on a caught program's token (see MarkCaught). It's
// its own mark, not OfflineMark: letting a catch go never takes away a
// folder's offline mark.
const CaughtMark = "ABA_CAUGHT"

// MarkCaught puts the caught mark on pid's token, the moment it's frozen:
// the firewall's filter for it (netguard.CutCaught) blocks every connection
// pid makes or takes, and what it starts carries the mark from its first
// instant. Needs the service's rights.
func MarkCaught(pid uint32) error {
	if _, ok := namedMarkOf(pid, CaughtMark); ok {
		return nil
	}
	err := setNamedMark(pid, CaughtMark, "1", attrOpAdd)
	if err != nil {
		if _, ok := namedMarkOf(pid, CaughtMark); ok {
			return nil
		}
	}
	return err
}

// UnmarkCaught takes the caught mark off pid's token.
func UnmarkCaught(pid uint32) error {
	if _, ok := namedMarkOf(pid, CaughtMark); !ok {
		return nil
	}
	return setNamedMark(pid, CaughtMark, "", attrOpDelete)
}

// Caught reports whether pid's token carries the caught mark.
func Caught(pid uint32) bool {
	_, ok := namedMarkOf(pid, CaughtMark)
	return ok
}
