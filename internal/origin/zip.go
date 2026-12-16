package origin

// Does a zip list a file? Only its list of files (the central directory)
// is read, one entry at a time, within fixed limits: the zip is a
// stranger's file (it sits next to a caught program), so its list can be
// huge or lie. Nothing is unpacked.

import (
	"bufio"
	"encoding/binary"
	"io"
	"strings"
)

const (
	zipMaxEntries = 100000
	zipMaxDir     = 32 << 20 // bytes of the list read, at most
)

// ZipLists reports whether the zip r (size bytes) lists a file whose name
// (its last part) is name, case aside, of exactly fsize bytes unpacked.
// A broken, odd or too-big list: false.
func ZipLists(r io.ReaderAt, size int64, name string, fsize int64) bool {
	if size < 22 || name == "" || fsize < 0 {
		return false
	}
	n := int64(22 + 65535)
	if n > size {
		n = size
	}
	buf := make([]byte, n)
	if _, err := r.ReadAt(buf, size-n); err != nil && err != io.EOF {
		return false
	}
	at := -1
	for i := len(buf) - 22; i >= 0; i-- {
		if buf[i] == 'P' && buf[i+1] == 'K' && buf[i+2] == 5 && buf[i+3] == 6 {
			at = i
			break
		}
	}
	if at < 0 {
		return false
	}
	le := binary.LittleEndian
	records, dirSize, dirOff := int64(le.Uint16(buf[at+10:])), int64(le.Uint32(buf[at+12:])), int64(le.Uint32(buf[at+16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOff == 0xffffffff {
		return false // (zip64: not read)
	}
	if dirSize > zipMaxDir || dirOff+dirSize > size || records > zipMaxEntries {
		return false
	}
	br := bufio.NewReaderSize(io.NewSectionReader(r, dirOff, dirSize), 64<<10)
	var h [46]byte
	for i := int64(0); i < records; i++ {
		if _, err := io.ReadFull(br, h[:]); err != nil || le.Uint32(h[:]) != 0x02014b50 {
			return false
		}
		usize := int64(le.Uint32(h[24:]))
		nl, el, cl := int(le.Uint16(h[28:])), int(le.Uint16(h[30:])), int(le.Uint16(h[32:]))
		rest := make([]byte, nl+el+cl)
		if _, err := io.ReadFull(br, rest); err != nil {
			return false
		}
		en := strings.ReplaceAll(string(rest[:nl]), `\`, "/")
		if j := strings.LastIndexByte(en, '/'); j >= 0 {
			en = en[j+1:]
		}
		if usize == fsize && en != "" && strings.EqualFold(en, name) {
			return true
		}
	}
	return false
}
