// Package fastread picks, out of every file open Windows reports through
// its event tracing (the Microsoft-Windows-Kernel-File provider's Create
// event), the few in the folders of your real stores, for "Protect my real
// data" (docs/real-data-guard.md; docs/test-runs/2026-12-10-realdata-fast.md).
//
// Windows can't be told which files to report: its only filter at the
// source for this provider is by event (Create alone, nothing else). So
// every open on the PC comes through, and the check for each must cost next
// to nothing: Match looks at the event's own bytes, allocates nothing, and
// does the real work (decoding the name) only for an open in a watched
// folder. This package is plain Go and runs anywhere, so it's tested on
// every system; the session itself is the service's (Windows only).
package fastread

import (
	"encoding/binary"
	"strings"
	"unicode"
	"unicode/utf16"
)

// The Create event of Microsoft-Windows-Kernel-File (its manifest, Windows
// 10 and 11):
//
//	version 0: Irp (pointer), ThreadId (pointer), FileObject (pointer),
//	           CreateOptions, CreateAttributes, ShareAccess (32 bits each),
//	           FileName (zero-terminated UTF-16)
//	version 1: Irp (pointer), FileObject (pointer), IssuingThreadId,
//	           CreateOptions, CreateAttributes, ShareAccess (32 bits each),
//	           FileName
//
// Later versions are read as version 1 (fields are added at the end); a
// name read wrong never matches a watched folder, so it costs nothing but
// the event.
const (
	CreateEvent = 12   // the Create event's ID
	CreateKW    = 0x80 // KERNEL_FILE_KEYWORD_CREATE
)

// CreateName is the FileName field of a Create event's payload d, as the
// raw UTF-16 bytes (no terminator; nil if d is too short). ptr is the size
// of a pointer in the event (8, or 4 for a 32-bit one).
func CreateName(version uint8, ptr int, d []byte) []byte {
	off := 2*ptr + 16
	if version == 0 {
		off = 3*ptr + 12
	}
	if off >= len(d) {
		return nil
	}
	d = d[off:]
	// The name is the last field: its terminator is the payload's last two
	// bytes (no scan through every open's name).
	if n := len(d) &^ 1; version <= 1 && n >= 2 && d[n-2] == 0 && d[n-1] == 0 && (n == 2 || d[n-4] != 0 || d[n-3] != 0) {
		return d[:n-2]
	}
	for i := 0; i+1 < len(d); i += 2 {
		if d[i] == 0 && d[i+1] == 0 {
			return d[:i]
		}
	}
	return d[:len(d)&^1]
}

// CreateOptions is the CreateOptions field (its top 8 bits are the
// disposition: open, create, overwrite…), 0 if d is too short.
func CreateOptions(version uint8, ptr int, d []byte) uint32 {
	off := 2*ptr + 4
	if version == 0 {
		off = 3 * ptr
	}
	if off+4 > len(d) {
		return 0
	}
	return binary.LittleEndian.Uint32(d[off:])
}

// Disposition values (the top 8 bits of CreateOptions) that make a new
// file: an open that creates its file reads nothing that was there.
// (FILE_SUPERSEDE is 0, and so is a field that carries no disposition at
// all: it's taken for a read, never dropped.)
const (
	dispCreate    = 2 // FILE_CREATE
	dispOverwrite = 4 // FILE_OVERWRITE
	dispOverIf    = 5 // FILE_OVERWRITE_IF
)

// Reads reports whether an open with these CreateOptions can read what's in
// the file: not one that replaces it with a new, empty one. (The event
// doesn't say what access was asked for: an open only to look at the
// file's size counts as a read here. The Security log's report, which
// says, still comes later.)
func Reads(opts uint32) bool {
	switch opts >> 24 {
	case dispCreate, dispOverwrite, dispOverIf:
		return false
	}
	return true
}

// Matcher knows the watched folders, in the kernel's form
// (\Device\HarddiskVolume3\Users\bob\AppData\Local\Google\Chrome\User
// Data\Default), and says whether an open is of a file right in one.
// It's read-only once made: swap a new one in to change the folders.
type Matcher struct {
	lens  [maxLen/64 + 1]uint64 // folder lengths in UTF-16 units, as a bit set
	byKey map[uint64][]string   // folder hash -> the folders (lower case)
}

// maxLen is the longest folder kept (in UTF-16 units): a longer one is left
// to the Security log.
const maxLen = 2048

// NewMatcher makes a Matcher for the folders dirs (kernel paths; case
// doesn't matter; a trailing \ is ignored).
func NewMatcher(dirs []string) *Matcher {
	m := &Matcher{byKey: map[uint64][]string{}}
	for _, d := range dirs {
		d = strings.TrimRight(d, `\`)
		u := utf16.Encode([]rune(d))
		if len(u) == 0 || len(u) > maxLen {
			continue
		}
		m.lens[len(u)/64] |= 1 << (len(u) % 64)
		k := hash(u)
		low := strings.ToLower(d)
		if !contains(m.byKey[k], low) {
			m.byKey[k] = append(m.byKey[k], low)
		}
	}
	return m
}

// Len is how many folders m watches.
func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	n := 0
	for _, v := range m.byKey {
		n += len(v)
	}
	return n
}

// Match reports whether name (a FileName's raw UTF-16 bytes, as CreateName
// gives it) is a file right in one of m's folders, and gives its path (the
// kernel's form) when it is. Nothing is allocated unless it is.
func (m *Matcher) Match(name []byte) (string, bool) {
	if m == nil || len(m.byKey) == 0 {
		return "", false
	}
	// Where the folder part ends (the last \).
	n := len(name) / 2
	last := -1
	for i := n - 1; i >= 0; i-- {
		if name[2*i] == '\\' && name[2*i+1] == 0 {
			last = i
			break
		}
	}
	if last <= 0 || last == n-1 || last > maxLen {
		return "", false
	}
	if m.lens[last/64]&(1<<(last%64)) == 0 {
		return "", false // no watched folder that long: most opens end here
	}
	k := uint64(offset)
	for i := 0; i < last; i++ {
		k = (k ^ uint64(fold(binary.LittleEndian.Uint16(name[2*i:])))) * prime
	}
	dirs := m.byKey[k]
	if len(dirs) == 0 {
		return "", false
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(name[2*i:])
	}
	p := string(utf16.Decode(u))
	dir := strings.ToLower(string(utf16.Decode(u[:last])))
	if !contains(dirs, dir) {
		return "", false // (two folders with one hash)
	}
	return p, true
}

// MatchString is Match for a path already decoded (a network path mapped
// back to the file on this PC: see Network).
func (m *Matcher) MatchString(p string) (string, bool) {
	u := utf16.Encode([]rune(p))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return m.Match(b)
}

// Network reports whether name (raw UTF-16, as CreateName gives it) is a
// file on a network path (\Device\Mup\…, \Device\LanmanRedirector\…): a
// file share, perhaps this PC's own (package loopback). Nothing is
// allocated.
func Network(name []byte) bool {
	return prefixFold(name, `\device\mup\`) || prefixFold(name, `\device\lanmanredirector\`)
}

// String is name decoded.
func String(name []byte) string {
	u := make([]uint16, len(name)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(name[2*i:])
	}
	return string(utf16.Decode(u))
}

// prefixFold: name starts with pre (ASCII, lower case), whatever the case.
func prefixFold(name []byte, pre string) bool {
	if len(name) < 2*len(pre) {
		return false
	}
	for i := 0; i < len(pre); i++ {
		if name[2*i+1] != 0 || fold(uint16(name[2*i])) != uint16(pre[i]) {
			return false
		}
	}
	return true
}

const (
	offset = 14695981039346656037
	prime  = 1099511628211
)

func hash(u []uint16) uint64 {
	k := uint64(offset)
	for _, c := range u {
		k = (k ^ uint64(fold(c))) * prime
	}
	return k
}

// fold is a UTF-16 unit in lower case (the halves of a pair as they are:
// Windows compares names unit by unit too).
func fold(c uint16) uint16 {
	switch {
	case c >= 'A' && c <= 'Z':
		return c + 32
	case c < 0x80, c >= 0xD800 && c < 0xE000:
		return c
	}
	if r := unicode.ToLower(rune(c)); r < 0x10000 {
		return uint16(r)
	}
	return c
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
