package fastread

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

const chromeDir = `\Device\HarddiskVolume3\Users\bob\AppData\Local\Google\Chrome\User Data\Default`

// createEvent builds a Create event's payload as Windows writes it.
func createEvent(version uint8, ptr int, opts uint32, name string) []byte {
	var d []byte
	putPtr := func(v uint64) {
		b := make([]byte, ptr)
		if ptr == 8 {
			binary.LittleEndian.PutUint64(b, v)
		} else {
			binary.LittleEndian.PutUint32(b, uint32(v))
		}
		d = append(d, b...)
	}
	put32 := func(v uint32) { d = binary.LittleEndian.AppendUint32(d, v) }
	if version == 0 {
		putPtr(0xffff1111) // Irp
		putPtr(0x2222)     // ThreadId
		putPtr(0xffff3333) // FileObject
	} else {
		putPtr(0xffff1111) // Irp
		putPtr(0xffff3333) // FileObject
		put32(0x4444)      // IssuingThreadId
	}
	put32(opts)
	put32(0x80) // CreateAttributes
	put32(7)    // ShareAccess
	for _, c := range utf16.Encode([]rune(name)) {
		d = binary.LittleEndian.AppendUint16(d, c)
	}
	return append(d, 0, 0)
}

func TestCreateNameEveryLayout(t *testing.T) {
	name := chromeDir + `\Login Data`
	for _, v := range []uint8{0, 1, 2} {
		for _, ptr := range []int{8, 4} {
			d := createEvent(v, ptr, 1<<24, name)
			got := CreateName(v, ptr, d)
			if s := decode(got); s != name {
				t.Errorf("v%d ptr %d: %q", v, ptr, s)
			}
			if o := CreateOptions(v, ptr, d); o != 1<<24 {
				t.Errorf("v%d ptr %d: options %#x", v, ptr, o)
			}
		}
	}
	if CreateName(1, 8, []byte{1, 2, 3}) != nil {
		t.Error("a short payload gave a name")
	}
	// (No terminator: the rest.)
	d := createEvent(1, 8, 0, name)
	if decode(CreateName(1, 8, d[:len(d)-2])) != name {
		t.Error("unterminated name")
	}
	if got := decode(CreateName(2, 8, append(d, raw("extra\x00")...))); got != name {
		t.Fatalf("later field included in name: %q", got)
	}
}

func decode(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func raw(s string) []byte {
	var d []byte
	for _, c := range utf16.Encode([]rune(s)) {
		d = binary.LittleEndian.AppendUint16(d, c)
	}
	return d
}

// Only files right in a watched folder, whatever the case; never the folder
// itself, a sub-folder's file, a neighbour with a longer or shorter name, or
// another drive's same path.
func TestMatcherPicksOnlyWatchedFolders(t *testing.T) {
	m := NewMatcher([]string{chromeDir, `\Device\HarddiskVolume3\Users\bob\AppData\Roaming\Exodus\exodus.wallet\`, `\Device\HarddiskVolume3\Users\zoë\AppData\Roaming\discord\Local Storage\leveldb`})
	if m.Len() != 3 {
		t.Fatalf("len %d", m.Len())
	}
	yes := []string{
		chromeDir + `\Login Data`,
		strings.ToUpper(chromeDir) + `\Local State`,
		`\Device\HarddiskVolume3\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`,
		`\Device\HarddiskVolume3\Users\ZOË\AppData\Roaming\discord\Local Storage\leveldb\000003.log`,
	}
	for _, p := range yes {
		got, ok := m.Match(raw(p))
		if !ok || got != p {
			t.Errorf("%q: %q %v", p, got, ok)
		}
	}
	no := []string{
		chromeDir,                      // the folder itself (as a file of its parent)
		chromeDir + `\`,                // a name ending in \
		chromeDir + `\Network\Cookies`, // a sub-folder (watched as its own folder when it's a store's)
		chromeDir + `X\Login Data`,
		`\Device\HarddiskVolume4\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\HarddiskVolume3\Windows\System32\kernel32.dll`,
		`Login Data`,
		``,
	}
	for _, p := range no {
		if got, ok := m.Match(raw(p)); ok {
			t.Errorf("%q matched (%q)", p, got)
		}
	}
	var nilM *Matcher
	if _, ok := nilM.Match(raw(yes[0])); ok {
		t.Error("nil matcher matched")
	}
}

func TestReadsLeavesOutOnlyNewFiles(t *testing.T) {
	for disp, want := range map[uint32]bool{0: true, 1: true, 2: false, 3: true, 4: false, 5: false} {
		if Reads(disp<<24|0x40) != want {
			t.Errorf("disposition %d: %v", disp, !want)
		}
	}
}

// What an open that isn't in a watched folder costs: nothing allocated (the
// check every open on the PC goes through).
func TestMatchAllocatesNothingForOtherOpens(t *testing.T) {
	m := NewMatcher([]string{chromeDir})
	same := raw(`\Device\HarddiskVolume3\Users\bob\AppData\Local\Google\Chrome\User Data\Profile\Login Data`) // same length, other folder
	other := raw(`\Device\HarddiskVolume3\Windows\System32\drivers\etc\hosts`)
	if n := testing.AllocsPerRun(1000, func() { m.Match(same); m.Match(other) }); n != 0 {
		t.Errorf("%v allocations per other open", n)
	}
}

func BenchmarkMatchOtherOpen(b *testing.B) {
	m := NewMatcher([]string{chromeDir, `\Device\HarddiskVolume3\Users\bob\AppData\Roaming\Exodus\exodus.wallet`})
	d := createEvent(1, 8, 1<<24, `\Device\HarddiskVolume3\Program Files\Some App\data\cache\index-0001.bin`)
	for b.Loop() {
		m.Match(CreateName(1, 8, d))
	}
}

// Network: a network path in any case, nothing else; MatchString agrees
// with Match.
func TestNetworkAndMatchString(t *testing.T) {
	raw := func(s string) []byte {
		var b []byte
		for _, c := range utf16.Encode([]rune(s)) {
			b = append(b, byte(c), byte(c>>8))
		}
		return b
	}
	for s, want := range map[string]bool{
		`\Device\Mup\localhost\C$\x`: true, `\DEVICE\MUP\x`: true, `\Device\LanmanRedirector\;Z:0\h\s\x`: true,
		`\Device\HarddiskVolume3\Users\x`: false, `\Device\Mu`: false, ``: false, `\Device\Mupx\y`: false,
	} {
		if got := Network(raw(s)); got != want {
			t.Errorf("Network(%q) = %v", s, got)
		}
	}
	m := NewMatcher([]string{`\Device\HarddiskVolume3\Users\bob\Chrome\Default`})
	if p, ok := m.MatchString(`\device\harddiskvolume3\users\BOB\chrome\default\Login Data`); !ok || !strings.HasSuffix(p, `Login Data`) {
		t.Errorf("MatchString: %q %v", p, ok)
	}
	if String(raw(`\Device\Mup\é\x`)) != `\Device\Mup\é\x` {
		t.Error("String")
	}
}
