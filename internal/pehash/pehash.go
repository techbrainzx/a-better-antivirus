// Package pehash gives a Windows program's SHA-256 without its Authenticode
// signature, so a program hashed when it was built still matches once it's
// code-signed (installer/build signs in place when a release has signing
// on). aba.exe carries its desktop app's digest from the release build
// (install.appSHA256) and installs only an aba-app.exe that matches it.
package pehash

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// Digest is the SHA-256 of program b with three parts left out: the header
// checksum, the certificate table's entry in the data directories, and the
// certificate table itself (the parts code signing writes). The same idea as
// Authenticode's own digest, simpler: sections aren't reordered.
func Digest(b []byte) (string, error) {
	le := binary.LittleEndian
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return "", errors.New("not a Windows program (no MZ header)")
	}
	pe := int(le.Uint32(b[0x3C:]))
	if pe < 0x40 || pe+24 > len(b) || string(b[pe:pe+4]) != "PE\x00\x00" {
		return "", errors.New("not a Windows program (no PE header)")
	}
	opt := pe + 24
	if opt+2 > len(b) {
		return "", errors.New("truncated optional header")
	}
	var numDirs, dirs int
	switch le.Uint16(b[opt:]) {
	case 0x20b: // PE32+
		numDirs, dirs = opt+108, opt+112
	case 0x10b: // PE32
		numDirs, dirs = opt+92, opt+96
	default:
		return "", errors.New("unknown optional header")
	}
	checksum := opt + 64
	sec := dirs + 4*8 // IMAGE_DIRECTORY_ENTRY_SECURITY
	if sec+8 > len(b) || le.Uint32(b[numDirs:]) < 5 {
		return "", errors.New("truncated data directories")
	}
	certAt, certSize := int(le.Uint32(b[sec:])), int(le.Uint32(b[sec+4:]))
	if certSize == 0 {
		certAt = len(b)
	} else {
		// The table is what code signing appends: after every section's data,
		// running to the end of the file. Anywhere else, "leaving it out"
		// would leave out whatever an attacker put there (a section's code
		// moved after a planted one, the entry pointed at the planted one).
		end, err := sectionsEnd(b, pe, opt)
		if err != nil {
			return "", err
		}
		if certAt < end || certAt+certSize != len(b) {
			return "", errors.New("the certificate table isn't at the end of the program, after its sections")
		}
	}
	if certAt < sec+8 || certAt > len(b) || certSize < 0 || certAt+certSize > len(b) {
		return "", errors.New("certificate table out of bounds")
	}
	h := sha256.New()
	h.Write(b[:checksum])
	h.Write(b[checksum+4 : sec])
	h.Write(b[sec+8 : certAt])
	h.Write(b[certAt+certSize:])
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sectionsEnd is where the last section's data ends in the file.
func sectionsEnd(b []byte, pe, opt int) (int, error) {
	le := binary.LittleEndian
	n := int(le.Uint16(b[pe+6:]))
	optSize := int(le.Uint16(b[pe+20:]))
	table := opt + optSize
	if n == 0 || table+40*n > len(b) {
		return 0, errors.New("truncated section table")
	}
	end := table + 40*n
	for i := 0; i < n; i++ {
		h := b[table+40*i:]
		size, at := int(le.Uint32(h[16:])), int(le.Uint32(h[20:]))
		if size == 0 {
			continue
		}
		if at+size > len(b) || at+size < at {
			return 0, errors.New("a section runs past the end of the file")
		}
		if at+size > end {
			end = at + size
		}
	}
	return end, nil
}
