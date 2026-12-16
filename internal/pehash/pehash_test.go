package pehash

import (
	"encoding/binary"
	"os"
	"testing"
)

// A program and the same program "signed" (a certificate table appended,
// its directory entry and the checksum set) have the same digest; any other
// change gives another.
func TestDigestIgnoresTheSignature(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Digest(b)
	if err != nil {
		t.Skipf("this test binary isn't a Windows program: %v", err)
	}
	le := binary.LittleEndian
	pe := int(le.Uint32(b[0x3C:]))
	opt := pe + 24
	dirs := opt + 112
	if le.Uint16(b[opt:]) == 0x10b {
		dirs = opt + 96
	}
	signed := append([]byte{}, b...)
	if le.Uint32(signed[dirs+32+4:]) != 0 {
		t.Skip("already signed")
	}
	at := len(signed)
	cert := make([]byte, 1024)
	for i := range cert {
		cert[i] = byte(i)
	}
	signed = append(signed, cert...)
	le.PutUint32(signed[dirs+32:], uint32(at))
	le.PutUint32(signed[dirs+36:], uint32(len(cert)))
	le.PutUint32(signed[opt+64:], 0x12345678)
	if s, err := Digest(signed); err != nil || s != d {
		t.Fatalf("signed digest %s, %v; want %s", s, err, d)
	}
	changed := append([]byte{}, b...)
	changed[len(changed)/2] ^= 1
	if c, _ := Digest(changed); c == d {
		t.Fatal("a changed program has the same digest")
	}
}

func TestDigestRefusesNonsense(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("MZ"), make([]byte, 4096)} {
		if _, err := Digest(b); err == nil {
			t.Errorf("Digest(%d bytes) worked", len(b))
		}
	}
}

// makePE builds a small PE32+ file with these sections' data (file
// alignment 0x200), and no certificate table.
func makePE(sections ...[]byte) []byte {
	le := binary.LittleEndian
	const peAt, optSize = 0x40, 240
	opt := peAt + 24
	table := opt + optSize
	headers := (table + 40*len(sections) + 0x1ff) &^ 0x1ff
	b := make([]byte, headers)
	b[0], b[1] = 'M', 'Z'
	le.PutUint32(b[0x3C:], peAt)
	copy(b[peAt:], "PE\x00\x00")
	le.PutUint16(b[peAt+4:], 0xAA64)
	le.PutUint16(b[peAt+6:], uint16(len(sections)))
	le.PutUint16(b[peAt+20:], optSize)
	le.PutUint16(b[opt:], 0x20b)
	le.PutUint32(b[opt+108:], 16)
	for i, data := range sections {
		raw := (len(data) + 0x1ff) &^ 0x1ff
		h := b[table+40*i:]
		copy(h, ".s"+string(rune('a'+i)))
		le.PutUint32(h[16:], uint32(raw))
		le.PutUint32(h[20:], uint32(len(b)))
		padded := make([]byte, raw)
		copy(padded, data)
		b = append(b, padded...)
	}
	return b
}

// sign appends a certificate table the way code signing does.
func sign(b []byte) []byte {
	le := binary.LittleEndian
	s := append([]byte{}, b...)
	cert := make([]byte, 1024)
	for i := range cert {
		cert[i] = byte(i * 7)
	}
	at := len(s)
	s = append(s, cert...)
	opt := 0x40 + 24
	le.PutUint32(s[opt+112+32:], uint32(at))
	le.PutUint32(s[opt+112+36:], uint32(len(cert)))
	le.PutUint32(s[opt+64:], 0xdeadbeef)
	return s
}

func TestDigestOfASyntheticProgram(t *testing.T) {
	code := []byte("the real code of the program")
	b := makePE(code, []byte("data"))
	d, err := Digest(b)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Digest(sign(b)); err != nil || s != d {
		t.Fatalf("signed: %s %v, want %s", s, err, d)
	}
	other := makePE([]byte("the evil code of the program"), []byte("data"))
	if o, _ := Digest(other); o == d {
		t.Fatal("another program has the same digest")
	}
}

// The reviewer's attack: a changed copy of a section inserted before the
// original, every section moved along, and the certificate table's entry
// pointed at the inserted block, so "leaving out the table" left out
// nothing but the attacker's code. It must not have the program's digest.
func TestDigestRefusesATableThatIsntTrailing(t *testing.T) {
	le := binary.LittleEndian
	code := []byte("the real code of the program")
	b := makePE(code, []byte("data"))
	want, _ := Digest(b)
	opt := 0x40 + 24
	table := opt + 240
	x := int(le.Uint32(b[table+20:])) // the first section's data
	n := int(le.Uint32(b[table+16:]))
	evilCode := make([]byte, n)
	copy(evilCode, "the evil code of the program")
	evil := append(append(append([]byte{}, b[:x]...), evilCode...), b[x:]...)
	// The loader now finds the evil block where the first section's data
	// was (its header is unchanged); the original follows it.
	le.PutUint32(evil[opt+112+32:], uint32(x+n)) // "the table": the real code, moved
	le.PutUint32(evil[opt+112+36:], uint32(n))
	if got, err := Digest(evil); err == nil && got == want {
		t.Fatal("an inserted block hid behind the certificate table entry: same digest")
	}
	// And the plain variant: the entry naming the inserted block itself.
	le.PutUint32(evil[opt+112+32:], uint32(x))
	if got, err := Digest(evil); err == nil && got == want {
		t.Fatal("same digest with the table entry on the inserted block")
	}
	// A table that's at the end but doesn't reach it (data after it).
	s := append(sign(b), 1, 2, 3)
	if _, err := Digest(s); err == nil {
		t.Error("data after the certificate table was accepted")
	}
}
