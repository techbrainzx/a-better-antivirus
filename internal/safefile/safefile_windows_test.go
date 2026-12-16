package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// pinned keeps pending oplock requests' buffers alive.
var pinned []any

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLookPlainFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.dll")
	write(t, p, "MZ hello")
	f := Look(p, Options{MaxHash: 1 << 20})
	sum := sha256.Sum256([]byte("MZ hello"))
	if f.Skip != "" || f.SHA256 != hex.EncodeToString(sum[:]) || f.Signature == nil || f.Signature.Signed || f.Size != 8 {
		t.Fatalf("facts = %+v", f)
	}
	if id, _ := paths.FileID(p); f.ID != id {
		t.Errorf("ID %q, paths.FileID %q", f.ID, id)
	}
	if found, skip := Probe(p); !found || skip != "" {
		t.Errorf("Probe = %v %q", found, skip)
	}
	if id, ok := ID(p); !ok || id != f.ID {
		t.Errorf("ID = %q %v", id, ok)
	}
	// A signed Windows file: checked through the handle (catalog).
	k := Look(`C:\Windows\System32\kernel32.dll`, Options{MaxHash: 64 << 20})
	if k.Signature == nil || !k.Signature.Valid {
		t.Errorf("kernel32.dll: %+v", k)
	}
	if big := Look(p, Options{MaxHash: 4}); big.Skip != SkipBig || big.SHA256 != "" {
		t.Errorf("too big: %+v", big)
	}
	if found, _ := Probe(filepath.Join(dir, "nope.dll")); found {
		t.Error("Probe found a missing file")
	}
	if m := Look(filepath.Join(dir, "nope.dll"), Options{}); !m.Missing {
		t.Errorf("missing: %+v", m)
	}
}

// Never another computer, a device or a pipe; never a path that needs folding.
func TestLookNotLocal(t *testing.T) {
	for _, p := range []string{`\\127.0.0.1\c$\Windows\win.ini`, `\\.\pipe\x`, `\\?\C:\Windows\win.ini`, `\\.\C:\Windows\win.ini`,
		`C:\Windows\..\Windows\win.ini`, `C:\Windows\.\win.ini`, `C:\Windows\\win.ini`, `relative.dll`, `C:`, `C:\`} {
		f := Look(p, Options{})
		if f.ID != "" || f.SHA256 != "" || f.Signature != nil {
			t.Errorf("%s: looked at: %+v", p, f)
		}
		if found, _ := Probe(p); found {
			t.Errorf("%s: Probe found it", p)
		}
	}
}

// A junction anywhere in the path (it could lead to another computer
// through \RPC Control) or a symbolic link at the end: not followed.
func TestLookThroughALink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o755)
	write(t, filepath.Join(real, "x.dll"), "MZ")
	j := filepath.Join(dir, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, real).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	f := Look(filepath.Join(j, "x.dll"), Options{})
	if f.Skip != SkipLink || f.ID != "" || f.SHA256 != "" {
		t.Fatalf("through a junction: %+v", f)
	}
	if found, skip := Probe(filepath.Join(j, "x.dll")); found || skip != SkipLink {
		t.Errorf("Probe through a junction: %v %q (a search must stop here)", found, skip)
	}
	if _, ok := ID(filepath.Join(j, "x.dll")); ok {
		t.Error("ID through a junction")
	}
	s := filepath.Join(dir, "s.dll")
	if err := os.Symlink(filepath.Join(real, "x.dll"), s); err == nil {
		if f := Look(s, Options{}); f.SHA256 != "" || f.ID != "" {
			t.Fatalf("a symbolic link: %+v", f)
		}
	}
}

// A hard link to a bait is the bait: recognised by the file, never read.
func TestLookHardLinkToBait(t *testing.T) {
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	write(t, bait, "secret")
	link := filepath.Join(dir, "innocent.dll")
	if err := os.Link(bait, link); err != nil {
		t.Fatal(err)
	}
	id, _ := paths.FileID(bait)
	f := Look(link, Options{Bait: func(x string) string {
		if x == id {
			return "desktop-passwords"
		}
		return ""
	}})
	if f.Bait != "desktop-passwords" || f.SHA256 != "" || f.Signature != nil {
		t.Fatalf("facts = %+v", f)
	}
}

// oplock requests a read-write-handle oplock on the file or stream at p and
// never acknowledges a break; it returns the handle to close.
func oplock(t *testing.T, p string) windows.Handle {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The request stays pending until a break: Windows writes its answer
	// into these later, so they live on the heap for good (pinned).
	in := &[3]uint32{1 | 12<<16, 1 | 2 | 4, 1}
	out := &[6]uint32{}
	ev, _ := windows.CreateEvent(nil, 1, 0, nil)
	ov := &windows.Overlapped{HEvent: ev}
	pinned = append(pinned, in, out, ov)
	if err := windows.DeviceIoControl(h, 0x00090240, (*byte)(unsafe.Pointer(&in[0])), 12, (*byte)(unsafe.Pointer(&out[0])), 24, nil, ov); err != windows.ERROR_IO_PENDING {
		t.Fatalf("oplock on %s: %v", p, err)
	}
	return h
}

// The download mark is read through the file's own handle, and a mark
// someone holds an oplock on (oplocks are per stream) isn't waited for.
func TestLookZone(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "dl.dll")
	write(t, p, "MZ")
	zone := "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://lab.example/x.zip\r\n"
	write(t, p+":Zone.Identifier", zone)
	if f := Look(p, Options{MaxHash: 1 << 20}); string(f.Zone) != zone {
		t.Fatalf("zone = %q", f.Zone)
	}
	h := oplock(t, p+":Zone.Identifier")
	defer windows.CloseHandle(h)
	start := time.Now()
	f := Look(p, Options{MaxHash: 1 << 20})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Look waited %v on the stream's oplock", d)
	}
	if f.Zone != nil || f.SHA256 == "" {
		t.Fatalf("held mark: %+v", f)
	}
}

// A file someone holds an oplock on (a frozen program never lets go): not
// waited for, at once.
func TestLookHeldFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "held.dll")
	write(t, p, "MZ held")
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	// FSCTL_REQUEST_OPLOCK, read-write-handle: pends until broken, and this
	// test never acknowledges a break.
	type reqIn struct {
		Version, Length uint16
		Level, Flags    uint32
	}
	type reqOut struct {
		Version, Length                 uint16
		Original, Level, Flags, Acc, Sh uint32
	}
	// (On the heap and kept: Windows answers into them when it breaks.)
	in := &reqIn{Version: 1, Length: uint16(unsafe.Sizeof(reqIn{})), Level: 1 | 2 | 4, Flags: 1}
	out := &reqOut{}
	ev, _ := windows.CreateEvent(nil, 1, 0, nil)
	ov := &windows.Overlapped{HEvent: ev}
	pinned = append(pinned, in, out, ov)
	err = windows.DeviceIoControl(h, 0x00090240, (*byte)(unsafe.Pointer(in)), uint32(unsafe.Sizeof(*in)),
		(*byte)(unsafe.Pointer(out)), uint32(unsafe.Sizeof(*out)), nil, ov)
	if err != windows.ERROR_IO_PENDING {
		t.Fatalf("oplock request: %v", err)
	}
	start := time.Now()
	f := Look(p, Options{MaxHash: 1 << 20})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Look waited %v on the oplock", d)
	}
	if f.Skip != SkipHeld || f.SHA256 != "" {
		t.Fatalf("facts = %+v", f)
	}
}

// OpenRead (the background check's reads of the program's files): a held file or a
// path through a link is refused at once; a plain one reads.
func TestOpenRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "prog.exe")
	write(t, p, "MZ program")
	f, err := OpenRead(p)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, _ := f.Read(b)
	f.Close()
	if string(b[:n]) != "MZ program" {
		t.Fatalf("read %q", b[:n])
	}
	h := oplock(t, p)
	defer windows.CloseHandle(h)
	start := time.Now()
	if f, err := OpenRead(p); err == nil {
		f.Close()
		t.Fatal("a held file was opened")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %v", d)
	}
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o755)
	write(t, filepath.Join(real, "x.exe"), "MZ")
	j := filepath.Join(dir, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, real).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if f, err := OpenRead(filepath.Join(j, "x.exe")); err == nil {
		f.Close()
		t.Fatal("opened through a junction")
	}
}

// A WOF-compressed file (compact /exe, CompactOS) is a reparse point that
// isn't a link: its contents come through the filter, so the fingerprint is
// the file's own and its signature checks out. A link is still refused.
func TestLookWOFCompressed(t *testing.T) {
	dir := t.TempDir()
	for _, src := range []string{`C:\Windows\System32\kernel32.dll`, `C:\Windows\System32\cmd.exe`} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, filepath.Base(src))
		write(t, p, string(b))
		if out, err := exec.Command("compact", "/c", "/exe:xpress4k", p).CombinedOutput(); err != nil {
			t.Fatalf("compact: %v %s", err, out)
		}
		_, _, _, _, filtered := openF(p)
		t.Logf("%s compacted: a WOF reparse point = %v (newer Windows compress without one)", filepath.Base(p), filtered)
		sum := sha256.Sum256(b)
		f := Look(p, Options{MaxHash: 64 << 20})
		if f.Skip != "" || f.SHA256 != hex.EncodeToString(sum[:]) || f.Signature == nil || !f.Signature.Valid {
			t.Fatalf("%s compressed: %+v (sig %+v)", src, f, f.Signature)
		}
		if found, skip := Probe(p); !found || skip != "" {
			t.Errorf("Probe: %v %q", found, skip)
		}
		if id, ok := ID(p); !ok || id != f.ID {
			t.Errorf("ID: %q %v", id, ok)
		}
	}
	// A symbolic link to one of them is still a link.
	s := filepath.Join(dir, "link.dll")
	if err := os.Symlink(filepath.Join(dir, "kernel32.dll"), s); err == nil {
		if f := Look(s, Options{}); f.SHA256 != "" || f.Skip != SkipLink {
			t.Fatalf("a link: %+v", f)
		}
	}
}

func TestLinkTag(t *testing.T) {
	for tag, want := range map[uint32]bool{0xA0000003: true, 0xA000000C: true, 0x80000017: false, 0x80000013: false, 0x8000001B: false} {
		if linkTag(tag) != want {
			t.Errorf("linkTag(%#x) = %v", tag, !want)
		}
	}
}

// A file rewritten in place, the same size, its change time put back (its
// owner can do that): its Stamp still differs, by its USN.
func TestStampSeesARewrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.exe")
	write(t, p, "MZ first")
	before, skip := Stat(p)
	if skip != "" {
		t.Fatal(skip)
	}
	if before.USN == 0 {
		t.Skip("this drive keeps no change journal: nothing is kept for its files (Stamp.Key is empty)")
	}
	if before.Key() == "" {
		t.Fatal("no key with a USN")
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(p), windows.GENERIC_WRITE|windows.FILE_WRITE_ATTRIBUTES, 7, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var n uint32
	if err := windows.WriteFile(h, []byte("MZ other"), &n, nil); err != nil {
		t.Fatal(err)
	}
	windows.FlushFileBuffers(h)
	b := struct {
		Creation, LastAccess, LastWrite, Change int64
		Attributes                              uint32
		_                                       uint32
	}{Change: before.Changed, LastWrite: before.Changed}
	err = windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&b)), uint32(unsafe.Sizeof(b)))
	windows.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := Stat(p)
	t.Logf("before %+v\nafter  %+v", before, after)
	if after.Changed != before.Changed {
		t.Logf("(this Windows didn't let the change time be put back)")
	}
	if after.Size != before.Size || after.ID != before.ID {
		t.Fatalf("not the same file and size: %+v %+v", before, after)
	}
	if after.Key() == before.Key() {
		t.Fatal("a rewritten file has the same key")
	}
	if f := Look(p, Options{MaxHash: 1 << 20}); f.Stamp() != after {
		t.Errorf("Look's stamp %+v, Stat's %+v", f.Stamp(), after)
	}
}

// A bait's identity through a profile folder moved by a junction (and a
// junction inside that), never through a link in the bait's own place or
// one to another computer.
func TestBaitIDThroughLocalLinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real", "inner")
	os.MkdirAll(real, 0o755)
	bait := filepath.Join(real, "Login Data")
	write(t, bait, "bait")
	want, ok := ID(bait)
	if !ok {
		t.Fatal("no ID for the bait itself")
	}
	mk := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("cmd", append([]string{"/c", "mklink"}, args...)...).CombinedOutput(); err != nil {
			t.Skipf("mklink %v: %v %s", args, err, out)
		}
	}
	prof := filepath.Join(dir, "Profile")
	mk("/J", prof, filepath.Join(dir, "real"))
	nested := filepath.Join(dir, "real", "nested")
	mk("/J", nested, real)
	for _, p := range []string{filepath.Join(prof, "inner", "Login Data"), filepath.Join(prof, "nested", "Login Data")} {
		if id, ok := BaitID(p); !ok || id != want {
			t.Errorf("BaitID(%s) = %q %v, want %q", p, id, ok, want)
		}
		if _, ok := ID(p); ok {
			t.Errorf("ID(%s) went through a link", p)
		}
	}
	rel := filepath.Join(dir, "rel")
	mk("/D", rel, `real\inner`) // a relative symbolic link
	if id, ok := BaitID(filepath.Join(rel, "Login Data")); !ok || id != want {
		t.Errorf("through a relative symbolic link: %q %v", id, ok)
	}
	// The bait itself a link: no identity.
	ln := filepath.Join(dir, "ln")
	mk(ln, bait)
	if _, ok := BaitID(ln); ok {
		t.Error("a link in the bait's place gave an identity")
	}
	// A folder link to another computer: refused before any connection.
	unc := filepath.Join(dir, "unc")
	mk("/D", unc, `\\127.0.0.1\C$\Windows`)
	if _, ok := BaitID(filepath.Join(unc, "win.ini")); ok {
		t.Error("an identity through a link to another computer")
	}
}
