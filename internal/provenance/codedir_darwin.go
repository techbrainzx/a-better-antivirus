package provenance

// The fingerprints of a program's code, read from the open file itself.
//
// A signature is read and checked with codesign, which looks at a file by
// its name, twice. Whatever is at that name between (or during) the looks,
// ABA opens the file once and reads the code's fingerprints (its CDHashes)
// from that open file: a check counts for the file only when what codesign
// checked carries one of them (see check).

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

const (
	lcCodeSignature  = 0x1d       // LC_CODE_SIGNATURE
	csSuperBlob      = 0xfade0cc0 // CSMAGIC_EMBEDDED_SIGNATURE
	csCodeDirectory  = 0xfade0c02 // CSMAGIC_CODEDIRECTORY
	csSlotCodeDir    = 0          // CSSLOT_CODEDIRECTORY
	csSlotAltCodeDir = 0x1000     // CSSLOT_ALTERNATE_CODEDIRECTORIES, up to 5
	maxSignatureSize = 64 << 20
)

// codeDirectoryHashes are the fingerprints (CDHashes, lower-case hex) of
// every code directory in the Mach-O program r: each processor's code in a
// universal one, each kind of hash. An error: not a program these can be
// read from (a script, say).
func codeDirectoryHashes(r io.ReaderAt) ([]string, error) {
	slices, err := codeSlices(r)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, hs := range slices {
		for _, h := range hs {
			if !hasString(out, h) {
				out = append(out, h)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no code signature")
	}
	return out, nil
}

// codeSlices are the fingerprints of each processor's code in the Mach-O
// program r, one list per slice (one for a program with one kind), in the
// file's order. A slice with no signature has none: a check that covers
// every slice (see check) never covers it.
func codeSlices(r io.ReaderAt) ([][]string, error) {
	type slice struct {
		at int64
		f  *macho.File
	}
	var slices []slice
	if ff, err := macho.NewFatFile(r); err == nil {
		for _, a := range ff.Arches {
			slices = append(slices, slice{int64(a.Offset), a.File})
		}
	} else if f, err2 := macho.NewFile(r); err2 == nil {
		slices = append(slices, slice{0, f})
	} else {
		return nil, err2
	}
	out := make([][]string, 0, len(slices))
	for _, s := range slices {
		hs, err := sliceHashes(r, s.at, s.f)
		if err != nil {
			return nil, err
		}
		out = append(out, hs)
	}
	return out, nil
}

func sliceHashes(r io.ReaderAt, at int64, f *macho.File) ([]string, error) {
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) < 16 || f.ByteOrder.Uint32(raw) != lcCodeSignature {
			continue
		}
		off, size := f.ByteOrder.Uint32(raw[8:]), f.ByteOrder.Uint32(raw[12:])
		if size < 12 || size > maxSignatureSize {
			return nil, errors.New("bad code signature size")
		}
		blob := make([]byte, size)
		if _, err := r.ReadAt(blob, at+int64(off)); err != nil {
			return nil, err
		}
		return superBlobHashes(blob)
	}
	return nil, nil
}

// superBlobHashes reads the code directories out of an embedded signature
// (all its numbers are big-endian).
func superBlobHashes(blob []byte) ([]string, error) {
	be := binary.BigEndian
	if be.Uint32(blob) != csSuperBlob {
		return nil, errors.New("not a code signature")
	}
	count := int(be.Uint32(blob[8:]))
	if 12+8*count > len(blob) {
		return nil, errors.New("bad code signature index")
	}
	var out []string
	for i := 0; i < count; i++ {
		typ, off := be.Uint32(blob[12+8*i:]), int(be.Uint32(blob[16+8*i:]))
		if typ != csSlotCodeDir && (typ < csSlotAltCodeDir || typ >= csSlotAltCodeDir+5) {
			continue
		}
		if off+8 > len(blob) || be.Uint32(blob[off:]) != csCodeDirectory {
			return nil, errors.New("bad code directory")
		}
		n := int(be.Uint32(blob[off+4:]))
		if n < 38 || off+n > len(blob) {
			return nil, errors.New("bad code directory length")
		}
		cd := blob[off : off+n]
		var sum []byte
		switch cd[37] { // hashType
		case 1:
			s := sha1.Sum(cd)
			sum = s[:]
		case 2, 3:
			s := sha256.Sum256(cd)
			sum = s[:]
		case 4:
			s := sha512.Sum384(cd)
			sum = s[:]
		default:
			return nil, errors.New("unknown code directory hash")
		}
		out = append(out, hex.EncodeToString(sum[:20]))
	}
	return out, nil
}

// FileCDHashes are the fingerprints (CDHashes, lower-case hex, 20 bytes as
// the kernel gives them) of the code in the program file at path: each
// processor's, each kind of hash. An error: not a signed Mach-O program
// (unsigned, a script) or not readable.
func FileCDHashes(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return codeDirectoryHashes(f)
}
