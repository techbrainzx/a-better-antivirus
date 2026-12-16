package service

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// holdOplock requests a read-write-handle (else read-handle) oplock on p
// and never lets go; close the handle to end it.
// pinned keeps pending oplock requests' buffers alive.
var pinned []any

func holdOplock(t *testing.T, p string) windows.Handle {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, level := range []uint32{1 | 2 | 4, 1 | 4} {
		// The request stays pending until a break: Windows writes its answer
		// into these later, so they live on the heap for good (pinned).
		in := &[3]uint32{1 | 12<<16, level, 1}
		out := &[6]uint32{}
		ev, _ := windows.CreateEvent(nil, 1, 0, nil)
		ov := &windows.Overlapped{HEvent: ev}
		pinned = append(pinned, in, out, ov)
		if err := windows.DeviceIoControl(h, 0x00090240, (*byte)(unsafe.Pointer(&in[0])), 12, (*byte)(unsafe.Pointer(&out[0])), 24, nil, ov); err == windows.ERROR_IO_PENDING {
			return h
		}
	}
	t.Fatalf("no oplock on %s", p)
	return 0
}

func padded(t *testing.T, dir string, size int64) string {
	t.Helper()
	p := filepath.Join(dir, "padded.exe")
	b, _ := os.ReadFile(`C:\Windows\System32\cmd.exe`)
	b[0x80] ^= 0x5a // (not the catalog's copy any more: unsigned)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, size); err != nil { // sparse-ish zeros: cheap to make, slow to hash
		t.Fatal(err)
	}
	return p
}

// A copy of ABA's program is ABA's; a file of another size is never read;
// one that's held or can't be reached safely isn't ABA's.
func TestIsSelf(t *testing.T) {
	exe, _ := os.Executable()
	s := &server{selfExe: exe, cliExe: exe}
	dir := t.TempDir()
	cp := filepath.Join(dir, "aba-test-1.exe")
	b, _ := os.ReadFile(exe)
	os.WriteFile(cp, b, 0o755)
	if !s.IsSelf(exe) || !s.IsSelf(cp) {
		t.Fatal("ABA's program or its copy not recognised")
	}
	big := padded(t, dir, 1536<<20)
	start := time.Now()
	if s.IsSelf(big) {
		t.Fatal("a padded program is ABA's")
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("IsSelf on a 1.5 GB file took %v: it was read", d)
	}
	h := holdOplock(t, cp)
	defer windows.CloseHandle(h)
	// (Recognised before by its fingerprint, cached; a new copy held from
	// the start can't be read, so it isn't ABA's.)
	cp2 := filepath.Join(dir, "aba-test-2.exe")
	os.WriteFile(cp2, b, 0o755)
	h2 := holdOplock(t, cp2)
	defer windows.CloseHandle(h2)
	start = time.Now()
	if s.IsSelf(cp2) {
		t.Error("a held file was taken for ABA's")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("IsSelf waited %v on an oplock", d)
	}
}

// Signatures and fingerprints before the alert: never waiting on an
// oplock, never hashing gigabytes, never through a link; what couldn't be
// checked is unsigned.
func TestVerifyAndHashSafely(t *testing.T) {
	s := &server{}
	if r := s.verifyFile(`C:\Windows\System32\kernel32.dll`); !r.Valid {
		t.Fatalf("kernel32: %+v", r)
	}
	dir := t.TempDir()
	big := padded(t, dir, 1536<<20)
	start := time.Now()
	r := s.verifyFile(big)
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("verifying a 1.5 GB unsigned file took %v: it was read", d)
	}
	if r.Valid || r.Unchecked != provenance.UncheckedBig {
		t.Errorf("padded: %+v", r)
	}
	if h := s.hashFile(big); h != "" {
		t.Error("hashed a 1.5 GB file before the alert")
	}
	held := filepath.Join(dir, "held.exe")
	b, _ := os.ReadFile(`C:\Windows\System32\cmd.exe`)
	os.WriteFile(held, b, 0o755)
	hh := holdOplock(t, held)
	defer windows.CloseHandle(hh)
	start = time.Now()
	r = s.verifyFile(held)
	// (Holding its own file is the program's doing: no signature, not
	// Unknown, so it earns no pass.)
	if d := time.Since(start); d > 2*time.Second || r.Valid || r.Unknown || !strings.HasPrefix(r.Error, "not checked") {
		t.Errorf("held: %v, %+v", d, r)
	}
	if h := s.hashFile(held); h != "" {
		t.Error("hashed a held file")
	}
}

// A DLL from the program's own folder that isn't signed is found (marked
// offline with `attrib +O` or not, held under an oplock); one that's a
// Windows DLL (catalog-signed copy) isn't.
func TestSideLoaded(t *testing.T) {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	s := &server{}
	signed := filepath.Join(dir, "abaside-signed.dll")
	b, _ := os.ReadFile(`C:\Windows\System32\dwmapi.dll`)
	os.WriteFile(signed, b, 0o644)
	unsigned := filepath.Join(dir, "abaside-unsigned.dll")
	b2 := append([]byte(nil), b...)
	pe := int(b2[0x3c]) | int(b2[0x3d])<<8
	b2[pe+8] ^= 0x5a
	os.WriteFile(unsigned, b2, 0o644)
	defer os.Remove(signed)
	defer os.Remove(unsigned)
	hs, err := windows.LoadLibrary(signed)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.FreeLibrary(hs)
	if dll, why, unsure := s.sideLoaded(uint32(os.Getpid()), exe, 30*time.Second); dll != "" || unsure != "" {
		t.Fatalf("with a signed DLL only: %q %q %q", dll, why, unsure)
	}
	// Marked offline (attrib +O): a mark anyone can put on their own file,
	// not a cloud file. Still read, still unsigned.
	if err := windows.SetFileAttributes(windows.StringToUTF16Ptr(unsigned), windows.FILE_ATTRIBUTE_OFFLINE|windows.FILE_ATTRIBUTE_ARCHIVE); err != nil {
		t.Fatal(err)
	}
	hu, err := windows.LoadLibrary(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if dll, why, _ := s.sideLoaded(uint32(os.Getpid()), exe, 30*time.Second); !strings.EqualFold(dll, unsigned) || why == "" || strings.Contains(why, "couldn't check") {
		t.Fatalf("+O: found %q (%q), want %q", dll, why, unsigned)
	}
	windows.FreeLibrary(hu)
	// Held under an oplock by the program: it kept ABA from checking it,
	// so that's held against it.
	held := filepath.Join(dir, "abaside-held.dll")
	os.WriteFile(held, b2, 0o644)
	defer os.Remove(held)
	hh, err := windows.LoadLibrary(held)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.FreeLibrary(hh)
	oh := holdOplock(t, held)
	defer windows.CloseHandle(oh)
	start := time.Now()
	dll, why, _ := s.sideLoaded(uint32(os.Getpid()), exe, 30*time.Second)
	if !strings.EqualFold(dll, held) || !strings.Contains(why, "holding it") || time.Since(start) > 2*time.Second {
		t.Fatalf("held: found %q (%q) in %v, want %q", dll, why, time.Since(start), held)
	}
}

// What a DLL check found, judged: anything the program could cause is
// held against it (the first such DLL, after any it couldn't check), a
// DLL padded past maxVerify too; a slow or busy check of an
// ordinary one is only said; a time limit is kept across all of them.
func TestJudgeDLLs(t *testing.T) {
	img := `C:\Users\bob\AppData\Local\App\app.exe`
	in := func(n string) string { return `C:\Users\bob\AppData\Local\App\` + n }
	results := map[string]struct {
		r    provenance.Result
		size int64
	}{
		in("ok.dll"):       {provenance.Result{Signed: true, Valid: true, Signer: "App Inc"}, 1 << 20},
		in("slow.dll"):     {safefile.Unchecked(safefile.SkipSlow), 2 << 20},
		in("busy.dll"):     {safefile.Unchecked(safefile.SkipBusy), 2 << 20},
		in("held.dll"):     {safefile.Unchecked(safefile.SkipHeld), 2 << 20},
		in("link.dll"):     {safefile.Unchecked(safefile.SkipLink), 2 << 20},
		in("stream.dll"):   {safefile.Unchecked(safefile.SkipStream), 2 << 20},
		in("big.dll"):      {provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBig, Error: "not checked: too big"}, 600 << 20},
		in("bad.dll"):      {provenance.Result{Signed: true, Error: "hash mismatch"}, 1 << 20},
		in("plain.dll"):    {provenance.Result{}, 1 << 20},
		in("cloud.dll"):    {safefile.Unchecked(safefile.SkipCloud), 1 << 20},
		in("bareslow.dll"): {safefile.Unchecked(safefile.SkipSlow), 500 << 20},
		in("barebusy.dll"): {safefile.Unchecked(safefile.SkipBusy), 1 << 20},
	}
	verify := func(p string, d time.Duration) (provenance.Result, safefile.Stamp) {
		r := results[p]
		return r.r, safefile.Stamp{ID: p, Size: r.size}
	}
	later := time.Now().Add(time.Minute)
	// (ok, slow, busy and big carry a signature of their own; the rest none.)
	noneOwn := func(p string, _ time.Duration) (bool, int64, string) {
		switch filepath.Base(p) {
		case "ok.dll", "slow.dll", "busy.dll", "big.dll":
			return true, 1 << 20, ""
		}
		return false, 1 << 20, ""
	}
	for _, c := range []struct {
		files       []string
		dll, why    string
		unsureParts []string
	}{
		{[]string{in("ok.dll"), `C:\Windows\System32\x.dll`}, "", "", nil},
		{[]string{in("slow.dll"), in("ok.dll")}, "", "", []string{"slow.dll", "took too long"}},
		{[]string{in("busy.dll")}, "", "", []string{"busy.dll", "too many"}},
		{[]string{in("cloud.dll")}, in("cloud.dll"), "aren't on this PC", nil}, // (a loaded DLL can't really be a cloud file)
		{[]string{in("slow.dll"), in("held.dll")}, in("held.dll"), "holding it", nil},
		{[]string{in("busy.dll"), in("link.dll")}, in("link.dll"), "link", nil},
		{[]string{in("stream.dll")}, in("stream.dll"), "stream", nil},
		{[]string{in("big.dll")}, in("big.dll"), "padded to 600 MB", nil},
		{[]string{in("ok.dll"), in("bad.dll")}, in("bad.dll"), "doesn't check out", nil},
		{[]string{in("slow.dll"), in("plain.dll")}, in("plain.dll"), "isn't signed", nil},
		// No signature of its own and a slow or busy check (an unsigned DLL
		// padded to 500 MB on a slow disk): held against it.
		{[]string{in("ok.dll"), in("bareslow.dll")}, in("bareslow.dll"), "no signature of its own", nil},
		{[]string{in("barebusy.dll")}, in("barebusy.dll"), "no signature of its own", nil},
	} {
		dll, why, unsure := judgeDLLs(c.files, true, img, later, noneOwn, verify)
		if dll != c.dll || !strings.Contains(why, c.why) {
			t.Errorf("%v: %q (%q), want %q (%q)", c.files, dll, why, c.dll, c.why)
		}
		for _, part := range c.unsureParts {
			if !strings.Contains(unsure, part) {
				t.Errorf("%v: unsure %q, want %q in it", c.files, unsure, part)
			}
		}
		if c.unsureParts == nil && unsure != "" {
			t.Errorf("%v: unsure %q", c.files, unsure)
		}
	}
	if _, _, unsure := judgeDLLs([]string{in("ok.dll")}, false, img, later, noneOwn, verify); !strings.Contains(unsure, "couldn't finish listing") {
		t.Errorf("an unfinished list: %q", unsure)
	}
	// Out of time: said, and the rest isn't checked.
	asked := 0
	count := func(p string, d time.Duration) (provenance.Result, safefile.Stamp) { asked++; return verify(p, d) }
	if dll, _, unsure := judgeDLLs([]string{in("plain.dll")}, true, img, time.Now().Add(-time.Second), noneOwn, count); dll != "" || asked != 0 || !strings.Contains(unsure, "out of time") {
		t.Errorf("out of time: %q %q (asked %d)", dll, unsure, asked)
	}
	// Each check gets only the time that's left.
	var gave time.Duration
	judgeDLLs([]string{in("ok.dll")}, true, img, time.Now().Add(300*time.Millisecond), noneOwn, func(p string, d time.Duration) (provenance.Result, safefile.Stamp) {
		gave = d
		return verify(p, d)
	})
	if gave > 300*time.Millisecond || gave <= 0 {
		t.Errorf("a check was given %v of 300ms left", gave)
	}
}

// A file rewritten in place (same identity, same size) isn't taken for
// what it was.
func TestNothingKeptAcrossARewrite(t *testing.T) {
	s := &server{}
	dir := t.TempDir()
	p := filepath.Join(dir, "app.exe")
	b, _ := os.ReadFile(`C:\Windows\System32\cmd.exe`)
	os.WriteFile(p, b, 0o644)
	h1 := s.hashFile(p)
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte{b[len(b)-1] ^ 0xff}, int64(len(b)-1))
	f.Close()
	if h2 := s.hashFile(p); h2 == h1 || h2 == "" {
		t.Fatalf("rewritten in place, same hash: %s %s", h1, h2)
	}
}

// With every safefile slot taken, a signature is Unknown as busy: never
// slow (that could earn a pass), never unsigned.
func TestVerifyBusy(t *testing.T) {
	stuck := make(chan struct{})
	for safefile.Go(func() { <-stuck }) {
	}
	r := (&server{}).verifyFile(`C:\Windows\System32\kernel32.dll`)
	close(stuck)
	if !r.Unknown || r.Unchecked != provenance.UncheckedBusy {
		t.Fatalf("busy: %+v", r)
	}
}

// A stream of ABA's own program shares its identity: never taken for it.
// And a first try at learning ABA's own files that fails is tried again.
func TestIsSelfStreamsAndRetry(t *testing.T) {
	dir := t.TempDir()
	exe, _ := os.Executable()
	b, _ := os.ReadFile(exe)
	own := filepath.Join(dir, "aba.exe")
	s := &server{selfExe: own, cliExe: own} // not there yet
	if s.IsSelf(exe) {
		t.Fatal("ABA's files unknown, yet something was taken for one")
	}
	os.WriteFile(own, b, 0o755)
	if !s.IsSelf(own) {
		t.Fatal("ABA's files weren't learnt once they were there")
	}
	os.WriteFile(own+":x", []byte("MZ evil"), 0o644)
	if s.IsSelf(own + ":x") {
		t.Fatal("a stream of ABA's program was taken for it")
	}
}

// Big DLLs with signatures of their own, loaded first, can't use up the
// time before a small one with none is checked; one with none that time
// runs out on counts against the program; what its header look says the
// program caused (held) or a DLL whose contents aren't here count too.
func TestJudgeDLLsOrder(t *testing.T) {
	img := `C:\Users\bob\AppData\Local\App\app.exe`
	in := func(n string) string { return `C:\Users\bob\AppData\Local\App\` + n }
	embedded := func(p string, d time.Duration) (bool, int64, string) {
		switch filepath.Base(p) {
		case "held.dll":
			return false, 0, safefile.SkipHeld
		case "away.dll":
			return false, 0, safefile.SkipCloud
		}
		if strings.HasPrefix(filepath.Base(p), "big") {
			return true, 400 << 20, ""
		}
		return false, 1 << 20, ""
	}
	var asked []string
	verify := func(p string, d time.Duration) (provenance.Result, safefile.Stamp) {
		asked = append(asked, filepath.Base(p))
		switch {
		case strings.HasPrefix(filepath.Base(p), "big"):
			time.Sleep(min(d, 400*time.Millisecond))
			return provenance.Result{Signed: true, Valid: true, Signer: "NVIDIA"}, safefile.Stamp{Size: 400 << 20}
		case filepath.Base(p) == "catalog.dll": // (none of its own, a catalog vouches: slow to find)
			time.Sleep(d)
			return provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows", Catalog: true}, safefile.Stamp{}
		}
		return provenance.Result{}, safefile.Stamp{Size: 1 << 20}
	}
	bigs := []string{in("big1.dll"), in("big2.dll"), in("big3.dll"), in("big4.dll")}
	dll, why, _ := judgeDLLs(append(bigs, in("evil.dll")), true, img, time.Now().Add(time.Second), embedded, verify)
	if dll != in("evil.dll") || why != "it isn't signed" || asked[0] != "evil.dll" {
		t.Fatalf("behind big signed DLLs: %q (%q), checked %v", dll, why, asked)
	}
	asked = nil
	dll, why, _ = judgeDLLs(append(bigs, in("catalog.dll"), in("evil.dll")), true, img, time.Now().Add(500*time.Millisecond), embedded, verify)
	if dll != in("evil.dll") || !strings.Contains(why, "ran out of time") {
		t.Fatalf("time run out on an unchecked DLL with no signature: %q (%q), checked %v", dll, why, asked)
	}
	for _, c := range []struct{ f, why string }{{"held.dll", "holding it"}, {"away.dll", "aren't on this PC"}} {
		if dll, why, _ := judgeDLLs([]string{in(c.f)}, true, img, time.Now().Add(time.Second), embedded, verify); dll != in(c.f) || !strings.Contains(why, c.why) {
			t.Errorf("%s: %q (%q)", c.f, dll, why)
		}
	}
	// Only big signed ones, and the time runs out on them: said, not held.
	if dll, _, unsure := judgeDLLs(bigs, true, img, time.Now().Add(500*time.Millisecond), embedded, verify); dll != "" || !strings.Contains(unsure, "out of time") {
		t.Errorf("signed ones only: %q, %q", dll, unsure)
	}
}

// A DLL's own signature, from its headers: a Windows DLL with one embedded
// or none (catalog-signed), a copy with one, a file that isn't a program.
func TestEmbeddedSignatureHeaders(t *testing.T) {
	exe, _ := os.Executable()
	if signed, _, skip := safefile.EmbeddedSignature(exe); signed || skip != "" {
		t.Errorf("the test program: %v %q", signed, skip)
	}
	dir := t.TempDir()
	txt := filepath.Join(dir, "x.dll")
	os.WriteFile(txt, []byte("not a program"), 0o644)
	if signed, _, skip := safefile.EmbeddedSignature(txt); signed || skip != "" {
		t.Errorf("not a program: %v %q", signed, skip)
	}
	for _, f := range []string{`C:\Windows\System32\dwmapi.dll`, `C:\Windows\System32\ntdll.dll`, `C:\Windows\System32\kernel32.dll`} {
		signed, _, skip := safefile.EmbeddedSignature(f)
		t.Logf("%s: own signature %v %q", f, signed, skip)
		if skip != "" {
			t.Errorf("%s: %q", f, skip)
		}
	}
	// A security directory filled in by hand (pointing into the middle of
	// the file, or at a table that isn't a signature) isn't one.
	b, _ := os.ReadFile(exe)
	pe := int(binary.LittleEndian.Uint32(b[0x3c:]))
	dirs := pe + 24 + 96
	if binary.LittleEndian.Uint16(b[pe+24:]) == 0x20b {
		dirs = pe + 24 + 112
	}
	for name, c := range map[string]struct{ off, n uint32 }{
		"inside":           {uint32(len(b) / 2), 4096},
		"at the end, junk": {uint32(len(b) - 64), 64},
	} {
		f := append([]byte(nil), b...)
		binary.LittleEndian.PutUint32(f[dirs+32:], c.off)
		binary.LittleEndian.PutUint32(f[dirs+36:], c.n)
		p := filepath.Join(dir, "fake-"+strings.ReplaceAll(name, " ", "")+".dll")
		os.WriteFile(p, f, 0o644)
		if signed, _, skip := safefile.EmbeddedSignature(p); signed || skip != "" {
			t.Errorf("%s: taken for a signature of its own (%q)", name, skip)
		}
	}
}

// ABA's own program is known through a junction in its install path
// (Program Files moved to another drive): the running file's own path is
// ABA's.
func TestOwnFilesThroughAJunction(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o755)
	exe, _ := os.Executable()
	b, _ := os.ReadFile(exe)
	own := filepath.Join(real, "aba.exe")
	os.WriteFile(own, b, 0o755)
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, real).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	s := &server{selfExe: filepath.Join(link, "aba.exe"), cliExe: filepath.Join(link, "aba.exe")}
	if !s.IsSelf(own) {
		t.Fatal("ABA's own program, installed through a junction, wasn't recognised")
	}
}

// A signature check slower than its time is Unknown as slow (never
// unsigned): see classify for what that excuses.
func TestVerifySlow(t *testing.T) {
	slow := func(string) { time.Sleep(700 * time.Millisecond) }
	beforeSignature.Store(&slow)
	defer beforeSignature.Store(nil)
	// (A copy nobody has checked yet: what's found is kept per file.)
	p := filepath.Join(t.TempDir(), "k.dll")
	b, _ := os.ReadFile(`C:\Windows\System32\kernel32.dll`)
	os.WriteFile(p, b, 0o644)
	r, _ := (&server{}).verifyWithin(p, 200*time.Millisecond)
	if !r.Unknown || r.Unchecked != provenance.UncheckedSlow {
		t.Fatalf("slow: %+v", r)
	}
}

// A long check waits (within its time) for a look to be free instead of
// answering "busy" at once.
func TestVerifyLongWaitsForASlot(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k2.dll")
	b, _ := os.ReadFile(`C:\Windows\System32\kernel32.dll`)
	os.WriteFile(p, b, 0o644)
	stuck := make(chan struct{})
	for safefile.Go(func() { <-stuck }) {
	}
	go func() { time.Sleep(600 * time.Millisecond); close(stuck) }()
	r := (&server{}).verifyLong(p, 5*time.Second)
	if !r.Valid {
		t.Fatalf("after a slot came free: %+v", r)
	}
}
