package firstseen

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fake is a store over made-up files: their marks, a clock and signers.
type fake struct {
	now    time.Time
	marks  map[string]string // path -> mark ("": can't be read)
	signer map[string]string
	asked  int
}

func newFake(t *testing.T) (*Store, *fake) {
	t.Helper()
	f := &fake{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), marks: map[string]string{}, signer: map[string]string{}}
	s := Open(filepath.Join(t.TempDir(), "first-seen.json"))
	s.Now = func() time.Time { return f.now }
	s.MarkOf = func(p string) (string, bool) { m := f.marks[p]; return m, m != "" }
	s.SignerOf = func(p string) string { f.asked++; return f.signer[p] }
	s.began = f.now
	return s, f
}

func abs(name string) string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\` + name
	}
	return "/opt/" + name
}

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// A program ABA watched run for days is that old to it; one it never saw
// run, or that changed since, arrived just now, whatever its file says.
func TestUnsignedFirstSight(t *testing.T) {
	s, f := newFake(t)
	tool, other := abs(`Tool\tool.exe`), abs(`Other\other.exe`)
	f.marks[tool] = "id1|v1"
	start := f.now
	s.Ran(tool)
	f.now = f.now.Add(days(8))
	if got := s.Unsigned(tool); !got.Equal(start) {
		t.Fatalf("used for 8 days: first seen %v, want %v", got, start)
	}
	// Never seen run: just now.
	f.marks[other] = "id2|v1"
	if got := s.Unsigned(other); !got.Equal(f.now) {
		t.Fatalf("never seen: %v", got)
	}
	// Overwritten (same path, new mark): just now, then that file's age.
	f.marks[tool] = "id1|v2"
	if got := s.Unsigned(tool); !got.Equal(f.now) {
		t.Fatalf("overwritten: %v", got)
	}
	then := f.now
	f.now = f.now.Add(time.Hour)
	if got := s.Unsigned(tool); !got.Equal(then) {
		t.Fatalf("the new file, an hour on: %v, want %v", got, then)
	}
	// The mark can't be read (no change journal, gone): just now.
	f.marks[tool] = ""
	if got := s.Unsigned(tool); !got.Equal(f.now) {
		t.Fatalf("mark not readable: %v", got)
	}
}

// The record of process starts finds a file changed since: its time starts
// again, before any rule looks.
func TestRanSeesAReplacement(t *testing.T) {
	s, f := newFake(t)
	tool := abs(`Tool\tool.exe`)
	f.marks[tool] = "a"
	s.Ran(tool)
	f.now = f.now.Add(days(20))
	f.marks[tool] = "b" // replaced
	s.Ran(tool)
	f.now = f.now.Add(days(2))
	if got := s.Unsigned(tool); !got.Equal(f.now.Add(-days(2))) {
		t.Fatalf("replaced 2 days ago: %v", got)
	}
}

// A signed app that updates itself in place (Chrome, Discord, an editor)
// keeps its time there, even when it updated before any rule looked at
// it: the record noted its signer when it first saw it run. Another
// signer's program at that path, or one with no valid signature, arrived
// just now.
func TestSignedSelfUpdateKeepsItsTime(t *testing.T) {
	s, f := newFake(t)
	app := abs(`Vendor\app.exe`)
	f.marks[app], f.signer[app] = "v1", "Vendor Ltd"
	start := f.now
	s.Ran(app)
	for i := 2; i <= 5; i++ { // weekly updates, each a new file
		f.now = f.now.Add(days(7))
		f.marks[app] = "v" + string(rune('0'+i))
		s.Ran(app)
	}
	if got := s.Signed(app, "vendor ltd"); !got.Equal(start) {
		t.Fatalf("self-updating signed app: %v, want %v", got, start)
	}
	// The same path now holding another signer's program.
	f.marks[app] = "x"
	if got := s.Signed(app, "Stolen Cert Co"); !got.Equal(f.now) {
		t.Fatalf("another signer's program: %v", got)
	}
	// Or one with no valid signature: a program of its own.
	f.marks[app] = "y"
	s.Ran(app)
	if got := s.Unsigned(app); !got.Equal(f.now) {
		t.Fatalf("unsigned file at a signed app's path: %v", got)
	}
	f.now = f.now.Add(days(30))
	f.marks[app] = "z"
	if got := s.Signed(app, "Vendor Ltd"); !got.Equal(f.now) {
		t.Fatalf("the signer's program back after an unsigned file: %v", got)
	}
}

// A signed program first seen with no signer known (asked nothing yet, or
// a look before the record's): the very file keeps its time; a changed
// one starts again.
func TestSignedWithoutKnownSigner(t *testing.T) {
	s, f := newFake(t)
	s.SignerOf = nil
	app := abs(`Vendor\app.exe`)
	f.marks[app] = "v1"
	start := f.now
	s.Ran(app)
	f.now = f.now.Add(days(3))
	if got := s.Signed(app, "Vendor Ltd"); !got.Equal(start) {
		t.Fatalf("the very file: %v", got)
	}
	f.now = f.now.Add(days(3))
	f.marks[app] = "v2"
	if got := s.Signed(app, "Vendor Ltd"); !got.Equal(start) {
		t.Fatalf("its signer known now, an update keeps it: %v", got)
	}
	s2, f2 := newFake(t)
	s2.SignerOf = nil
	f2.marks[app] = "v1"
	s2.Ran(app)
	f2.now = f2.now.Add(days(3))
	f2.marks[app] = "other"
	if got := s2.Signed(app, "Vendor Ltd"); !got.Equal(f2.now) {
		t.Fatalf("changed before its signer was known: %v", got)
	}
}

// The signer is asked once, when ABA first sees a program run; a program
// heard starting again within minutes isn't looked at again.
func TestRanIsCheap(t *testing.T) {
	s, f := newFake(t)
	app := abs(`Vendor\app.exe`)
	f.marks[app], f.signer[app] = "v1", "Vendor Ltd"
	looks := 0
	mark := s.MarkOf
	s.MarkOf = func(p string) (string, bool) { looks++; return mark(p) }
	for i := 0; i < 50; i++ {
		s.Ran(app)
		f.now = f.now.Add(time.Second)
	}
	if looks != 1 || f.asked != 1 {
		t.Fatalf("50 starts in a minute: %d looks, %d signer checks", looks, f.asked)
	}
	f.now = f.now.Add(recheck)
	s.Ran(app)
	if looks != 2 || f.asked != 1 {
		t.Fatalf("ten minutes on: %d looks, %d signer checks", looks, f.asked)
	}
	s.Ran("relative.exe")
	s.Ran("")
	if looks != 2 {
		t.Fatal("looked at a name that isn't a path")
	}
}

// Kept across a restart; a record ABA didn't write (times from the future,
// or before the record began) is not believed; a missing one begins now.
func TestKeptAcrossARestart(t *testing.T) {
	s, f := newFake(t)
	tool := abs(`Tool\tool.exe`)
	f.marks[tool] = "a"
	start := f.now
	s.Ran(tool)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(s.file); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("written as %v (%v)", fi.Mode(), err)
	}
	f.now = f.now.Add(days(10))
	s2 := Open(s.file)
	s2.Now, s2.MarkOf = s.Now, s.MarkOf
	if !s2.Began().Equal(start) {
		t.Fatalf("began %v, want %v", s2.Began(), start)
	}
	if got := s2.Unsigned(tool); !got.Equal(start) {
		t.Fatalf("after a restart: %v", got)
	}
	// Edited to say a program has been seen since long before.
	b, _ := os.ReadFile(s.file)
	bad := strings.Replace(string(b), `"f":`+itoa(start.Unix()), `"f":`+itoa(start.Unix()-int64(days(400)/time.Second)), 1)
	os.WriteFile(s.file, []byte(bad), 0o600)
	s3 := Open(s.file)
	s3.Now, s3.MarkOf = s.Now, s.MarkOf
	if got := s3.Unsigned(tool); !got.Equal(f.now) {
		t.Fatalf("a time from before the record began was believed: %v", got)
	}
	// None at all: begun now.
	s4 := Open(filepath.Join(t.TempDir(), "none.json"))
	if time.Since(s4.Began()) > time.Minute {
		t.Fatalf("a new record began %v", s4.Began())
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// At most Max programs: the ones last seen longest ago go first.
func TestCapped(t *testing.T) {
	s, f := newFake(t)
	s.SignerOf = nil
	for i := 0; i < Max+10; i++ {
		p := abs(`p\` + itoa(int64(i)) + `.exe`)
		f.marks[p] = "m"
		s.Ran(p)
		f.now = f.now.Add(time.Second)
	}
	if len(s.m) != Max {
		t.Fatalf("%d kept", len(s.m))
	}
	if _, ok := s.m[key(abs(`p\0.exe`))]; ok {
		t.Fatal("the oldest is still kept")
	}
}

// The real reader: a plain file's mark changes when it is written, and a
// file that isn't there has none.
func TestMarkOfARealFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool.exe")
	if err := os.WriteFile(p, []byte("one"), 0o755); err != nil {
		t.Fatal(err)
	}
	m1, ok := Mark(p)
	if !ok {
		t.Skip("no mark on this drive (no change journal)")
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(p, []byte("two"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Its times put back as they were: still another mark.
	old := time.Now().Add(-days(1000))
	os.Chtimes(p, old, old)
	m2, ok := Mark(p)
	if !ok || m2 == m1 {
		t.Fatalf("rewritten and back-dated: %q -> %q", m1, m2)
	}
	if _, ok := Mark(filepath.Join(dir, "gone.exe")); ok {
		t.Fatal("a file that isn't there has a mark")
	}
}

// A file the record of starts found replaced, before its signer was ever
// known, is that new file's age when it turns out to be signed: never the
// age of what was there before.
func TestReplacedBeforeItsSignerWasKnown(t *testing.T) {
	s, f := newFake(t)
	s.SignerOf = nil
	app := abs(`Vendor\app.exe`)
	f.marks[app] = "old"
	s.Ran(app)
	f.now = f.now.Add(days(30))
	f.marks[app] = "new" // written over, as administrator
	s.Ran(app)
	replaced := f.now
	f.now = f.now.Add(days(3))
	if got := s.Signed(app, "Stolen Cert Co"); !got.Equal(replaced) {
		t.Fatalf("signed file that replaced another: %v, want %v", got, replaced)
	}
}

// Past Max, the programs last seen longest ago are dropped, and a dropped
// one counts as never seen: just arrived. Pushing another program out can
// only ever make it newer (stricter), never older; whatever state it had
// (seen for weeks, replaced lately, its signer).
func TestDroppedIsNeverGentler(t *testing.T) {
	s, f := newFake(t)
	old, replaced, signed := abs(`Old\old.exe`), abs(`Repl\repl.exe`), abs(`Signed\app.exe`)
	f.marks[old], f.marks[replaced], f.marks[signed] = "o", "r1", "s"
	f.signer[signed] = "Vendor Ltd"
	for _, p := range []string{old, replaced, signed} {
		s.Ran(p)
	}
	f.now = f.now.Add(days(20))
	f.marks[replaced] = "r2"
	s.Ran(replaced) // replaced today
	f.now = f.now.Add(time.Hour)
	// Another program's flood of starts.
	for i := 0; i < Max+5; i++ {
		p := abs(`flood\` + itoa(int64(i)) + `.exe`)
		f.marks[p] = "m"
		s.Ran(p)
	}
	if len(s.m) > Max {
		t.Fatalf("%d kept", len(s.m))
	}
	if got := s.Unsigned(old); !got.Equal(f.now) {
		t.Fatalf("dropped, seen for weeks before: %v, want just now", got)
	}
	if got := s.Unsigned(replaced); !got.Equal(f.now) {
		t.Fatalf("dropped, replaced an hour ago: %v, want just now", got)
	}
	if got := s.Signed(signed, "Vendor Ltd"); !got.Equal(f.now) {
		t.Fatalf("dropped signed app: %v, want just now", got)
	}
}
