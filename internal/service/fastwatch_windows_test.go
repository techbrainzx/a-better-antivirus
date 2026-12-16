package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The real session, on a real Windows PC (as an administrator: event
// tracing sessions need it): a read of a file in a watched folder is
// handed over with the read's own time, well within a second; a file
// elsewhere, or in a sub folder, is not. It also prints how long after the
// read it came (the number the PC check measures end to end).
//
//	GOOS=windows go test -c -o fastwatch.test.exe ./internal/service
//	fastwatch.test.exe -test.run FastWatchReal -test.v   (in an admin prompt)
func TestFastWatchRealSession(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an administrator (event tracing)")
	}
	dir := pathForm(t.TempDir(), windows.GetLongPathName) // (TEMP may be in 8.3 form)
	sub := filepath.Join(dir, "Network")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "Login Data"), filepath.Join(sub, "Cookies"), filepath.Join(os.TempDir(), "aba-fast-other.txt")} {
		if err := os.WriteFile(p, []byte("not a secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer os.Remove(filepath.Join(os.TempDir(), "aba-fast-other.txt"))
	nt := procinfo.NTPath(dir)
	if nt == "" {
		t.Fatalf("no kernel path for %s", dir)
	}
	// Every spelling of the folder, as fastReadSync gives it (8.3 short names in any part:
	// with TEMP at C:\Users\ADMINI~1\AppData\Local\Temp, event tracing named the folder
	// ...\ADMINI~1\...\TESTFA~1\001, the test 2026-12-10).
	var watched []string
	for _, d := range fastSpellings(dir) {
		watched = append(watched, procinfo.NTPath(d))
	}
	t.Logf("watched as %d spellings: %v", len(watched), fastSpellings(dir))
	got := make(chan fastOpen, 64)
	f := &fastWatch{start: fastStart, hand: func(o fastOpen) { got <- o }, logf: t.Logf}
	f.sync(true, watched)
	if !f.on() {
		t.Fatal("the session didn't start (see the log above)")
	}
	defer f.stop()
	time.Sleep(500 * time.Millisecond) // (the session's first buffers)

	read := func(p string) time.Time {
		at := time.Now()
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			t.Fatal(err)
		}
		return at
	}
	read(filepath.Join(sub, "Cookies"))
	read(filepath.Join(os.TempDir(), "aba-fast-other.txt"))
	// By its short name as well (C:\...\LOGIND~1): heard, and made long.
	if sh := pathForm(filepath.Join(dir, "Login Data"), windows.GetShortPathName); sh != "" && !strings.EqualFold(sh, filepath.Join(dir, "Login Data")) {
		read(sh)
		select {
		case o := <-got:
			if p := fastDOS(o.nt); !strings.EqualFold(p, filepath.Join(dir, "Login Data")) {
				t.Errorf("short name %s heard as %q", sh, p)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("a read by the short name %s not heard", sh)
		}
	} else {
		t.Log("(no 8.3 short names on this volume (fsutil 8dot3name query): the short-name part is skipped)")
	}
	me := uint32(os.Getpid())
	var worst time.Duration
	for i := range 5 {
		at := read(filepath.Join(dir, "Login Data"))
		var o fastOpen
	wait:
		for {
			select {
			case o = <-got:
				// (by whichever name: once opened by its short name, Windows names later
				// opens of it by that one too; what counts is the file it is)
				if !strings.EqualFold(fastDOS(o.nt), filepath.Join(dir, "Login Data")) {
					t.Fatalf("handed an open outside the folder: %+v (%s)", o, fastDOS(o.nt))
				}
				if o.pid == me && !o.at.Before(at.Add(-50*time.Millisecond)) {
					break wait
				}
				t.Logf("(also: pid %d, an antivirus scanning it?)", o.pid)
			case <-time.After(2 * time.Second):
				t.Fatalf("read %d not heard within 2 s; %s", i+1, f.countsLocked())
			}
		}
		heard := time.Since(at)
		if d := o.at.Sub(at); d > 200*time.Millisecond {
			t.Errorf("the read's time is off by %s", d)
		}
		if p := fastDOS(o.nt); !strings.EqualFold(p, filepath.Join(dir, "Login Data")) {
			t.Errorf("back to a drive path: %q", p)
		}
		worst = max(worst, heard)
		t.Logf("read %d heard %d ms after it", i+1, heard.Milliseconds())
		time.Sleep(100 * time.Millisecond)
	}
	if worst > time.Second {
		t.Errorf("worst %s: slower than the Security log", worst)
	}
	t.Logf("worst %d ms; %s", worst.Milliseconds(), f.countsLocked())
}
