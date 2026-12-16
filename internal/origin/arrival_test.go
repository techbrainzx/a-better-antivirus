package origin

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"
)

// fakeFS is a made-up computer for Trace.
type fakeFS struct {
	marks map[string]*Origin
	zones map[string]int
	born  map[string]time.Time
	dirs  map[string][]string
	sizes map[string]int64
	zips  map[string][]byte
	asked []string // zips looked into
}

func (f *fakeFS) Mark(p string) (*Origin, int) {
	z, ok := f.zones[p]
	if !ok {
		z = -1
	}
	return f.marks[p], z
}
func (f *fakeFS) Born(p string) time.Time { return f.born[p] }
func (f *fakeFS) Names(d string) []string { return f.dirs[d] }
func (f *fakeFS) Size(p string) int64 {
	if s, ok := f.sizes[p]; ok {
		return s
	}
	return -1
}
func (f *fakeFS) Lists(z, name string, size int64) bool {
	f.asked = append(f.asked, z)
	b, ok := f.zips[z]
	return ok && ZipLists(bytes.NewReader(b), int64(len(b)), name, size)
}

func mkzip(t *testing.T, files map[string]int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for n, size := range files {
		fw, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		fw.Write(bytes.Repeat([]byte{'x'}, size))
	}
	w.Close()
	return buf.Bytes()
}

var t0 = time.Date(2026, 12, 3, 14, 2, 0, 0, time.UTC)

func TestTraceOwnStamp(t *testing.T) {
	f := &fakeFS{born: map[string]time.Time{`C:\Users\bob\Downloads\setup.exe`: t0}}
	own := &Origin{File: `C:\Users\bob\Downloads\setup.exe`, URL: "https://example.com/files/setup.exe", Referrer: "https://example.com/download"}
	a := Trace(own.File, own, 3, []Step{{Image: `C:\Windows\explorer.exe`}}, f)
	if a.Mark != own || a.From != "self" || a.Archive != "" || !a.Appeared.Equal(t0) {
		t.Fatalf("%+v", a)
	}
	s := Tell(a, `C:\Windows\explorer.exe`, "windows")
	got := s.Sentence(time.UTC)
	if want := "Downloaded from example.com on Dec 3 at 14:02. Then opened from File Explorer."; got != want {
		t.Fatalf("got %q", got)
	}
}

func TestTraceExplorerUnzip(t *testing.T) {
	// File Explorer's stamp on an unpacked file names the zip; the zip's
	// own stamp names the site.
	zipPath := `C:\Users\bob\Downloads\setup.zip`
	f := &fakeFS{marks: map[string]*Origin{zipPath: {File: zipPath, URL: "https://cdn.discordapp.com/attachments/1/2/setup.zip?ex=abc&hm=0123456789abcdef0123456789abcdef"}}}
	own := &Origin{File: `C:\Users\bob\Downloads\setup\setup.exe`, Referrer: zipPath}
	a := Trace(own.File, own, 3, nil, f)
	if a.Archive != zipPath || a.Link != LinkStamp || a.From != "archive" || a.Mark.URL == "" {
		t.Fatalf("%+v", a)
	}
	s := Tell(a, "", "windows")
	if s.Kind != "archive" || s.Chat != "Discord" || s.Unpacker != "File Explorer" {
		t.Fatalf("%+v", s)
	}
	got := s.Sentence(time.UTC)
	if want := "Came out of setup.zip, which came through Discord's file server (cdn.discordapp.com)."; got != want {
		t.Fatalf("got %q", got)
	}
	if strings.Contains(s.Short, "?") || strings.Contains(s.Full, "0123456789abcdef0123") {
		t.Fatalf("token shown: %q %q", s.Short, s.Full)
	}
}

func TestTraceZoneOnlyThenArchiveTool(t *testing.T) {
	// WinRAR 7.10+ keeps only the zone; WinRAR started it with the archive
	// on its command line: the archive's stamp has the site.
	rar := `D:\dl\Free Game.rar`
	f := &fakeFS{marks: map[string]*Origin{rar: {File: rar, URL: "https://files.example.net/g/Free%20Game.rar"}}}
	own := &Origin{File: `C:\Users\bob\AppData\Local\Temp\Rar$EXa1.2\game.exe`}
	chain := []Step{{Image: `C:\Program Files\WinRAR\WinRAR.exe`, CommandLine: `"C:\Program Files\WinRAR\WinRAR.exe" "D:\dl\Free Game.rar"`}}
	a := Trace(own.File, own, 3, chain, f)
	if a.Archive != rar || a.Link != LinkTool || a.Unpacker != "WinRAR.exe" || a.From != "archive" {
		t.Fatalf("%+v", a)
	}
	s := Tell(a, chain[0].Image, "windows")
	if got := s.Sentence(time.UTC); got != "Came out of Free Game.rar, which was downloaded from files.example.net. Then opened from inside WinRAR." {
		t.Fatalf("got %q", got)
	}
}

func TestTraceZoneOnlyNoArchive(t *testing.T) {
	own := &Origin{File: `C:\x\a.exe`}
	a := Trace(own.File, own, 3, nil, &fakeFS{})
	s := Tell(a, "", "windows")
	if s.Kind != "internet" || !strings.Contains(s.Sentence(time.UTC), "doesn't name the site") {
		t.Fatalf("%+v %q", s, s.Sentence(time.UTC))
	}
}

func TestTraceFolderNamedAfterZip(t *testing.T) {
	// 7-Zip "Extract to setup\": no stamp, but setup.zip next to the
	// folder lists setup.exe of the same size, and is older.
	dir, z, exe := `C:\Users\bob\Downloads`, `C:\Users\bob\Downloads\setup.zip`, `C:\Users\bob\Downloads\setup\setup.exe`
	f := &fakeFS{
		marks: map[string]*Origin{z: {File: z, URL: "https://example.org/setup.zip"}},
		born:  map[string]time.Time{z: t0, exe: t0.Add(time.Minute)},
		dirs:  map[string][]string{dir: {"setup.zip", "other.zip", "setup"}},
		sizes: map[string]int64{exe: 300},
		zips:  map[string][]byte{z: mkzip(t, map[string]int{"setup/setup.exe": 300})},
	}
	a := Trace(exe, nil, -1, nil, f)
	if a.Archive != z || a.Link != LinkFolder || a.From != "archive" {
		t.Fatalf("%+v", a)
	}
	// The same, but the zip doesn't hold a file that size: no claim.
	f.zips[z] = mkzip(t, map[string]int{"setup/setup.exe": 299})
	if a := Trace(exe, nil, -1, nil, f); a.Archive != "" || a.Why != WhyNone {
		t.Fatalf("claimed a zip that doesn't hold it: %+v", a)
	}
	// Made before the zip arrived: not from it.
	f.zips[z] = mkzip(t, map[string]int{"setup/setup.exe": 300})
	f.born[exe] = t0.Add(-time.Hour)
	if a := Trace(exe, nil, -1, nil, f); a.Archive != "" {
		t.Fatalf("file older than the zip: %+v", a)
	}
}

func TestTraceSameFolderListedZip(t *testing.T) {
	dir, z, exe := "/home/bob/Downloads", "/home/bob/Downloads/pack.zip", "/home/bob/Downloads/run.sh"
	f := &fakeFS{
		born:  map[string]time.Time{z: t0, exe: t0.Add(time.Second)},
		dirs:  map[string][]string{dir: {"pack.zip", "run.sh"}, "/home/bob": {"Downloads.zip"}},
		sizes: map[string]int64{exe: 12},
		zips:  map[string][]byte{z: mkzip(t, map[string]int{"pack/run.sh": 12})},
	}
	a := Trace(exe, nil, -1, nil, f)
	if a.Archive != z || a.Link != LinkListed || a.Mark != nil {
		t.Fatalf("%+v", a)
	}
	s := Tell(a, "", "linux")
	if got := s.Sentence(time.UTC); got != "Came out of pack.zip. ABA can't tell where pack.zip came from." {
		t.Fatalf("got %q", got)
	}
}

func TestTraceExplorerTempFolder(t *testing.T) {
	exe := `C:\Users\bob\AppData\Local\Temp\Temp1_free-robux.zip\free-robux.exe`
	a := Trace(exe, nil, -1, nil, &fakeFS{})
	if a.Archive != "free-robux.zip" || a.Link != LinkFolder || a.Unpacker != "explorer.exe" {
		t.Fatalf("%+v", a)
	}
}

func TestTraceStarterStamp(t *testing.T) {
	inst := `C:\Users\bob\Downloads\Installer.exe`
	f := &fakeFS{marks: map[string]*Origin{inst: {File: inst, URL: "https://get.example.com/Installer.exe"}}}
	a := Trace(`C:\Users\bob\AppData\Local\Temp\x7\svc.exe`, nil, -1, []Step{{Image: inst}, {Image: `C:\Windows\explorer.exe`}}, f)
	if a.From != "starter" || a.Starter != inst {
		t.Fatalf("%+v", a)
	}
	if got := Tell(a, inst, "windows").Sentence(time.UTC); got != "Started by Installer.exe, which was downloaded from get.example.com." {
		t.Fatalf("got %q", got)
	}
	// Only the nearest living program counts: further up is a guess.
	a = Trace(`C:\t\svc.exe`, nil, -1, []Step{{Image: `C:\Windows\System32\cmd.exe`}, {Image: inst}}, f)
	if a.From != "" || a.Why != WhyNone {
		t.Fatalf("%+v", a)
	}
}

func TestTraceUnknownWords(t *testing.T) {
	for _, c := range []struct {
		goos, zoneWord string
		zone           int
		want           string
	}{
		{"windows", "", -1, "copied from a USB stick"},
		{"windows", "", 1, "this PC or your local network"},
		{"darwin", "", -1, "curl"},
		{"linux", "", -1, "Linux browsers and download tools usually don't"},
	} {
		a := Trace("/x/y", nil, c.zone, nil, &fakeFS{})
		got := Tell(a, "", c.goos).Sentence(time.UTC)
		if !strings.HasPrefix(got, "ABA can't tell where this came from: ") || !strings.Contains(got, c.want) {
			t.Errorf("%s zone %d: %q", c.goos, c.zone, got)
		}
	}
}

func TestTraceHostileArchiveName(t *testing.T) {
	// An archive program's command line is the program's own: a name with
	// control and direction characters is shown without them.
	bad := "C:\\dl\\inv\u202Epiz.exe\x07.zip"
	f := &fakeFS{marks: map[string]*Origin{bad: {File: bad, URL: "https://x.example/a"}}}
	a := Trace(`C:\t\a.exe`, nil, -1, []Step{{Image: `C:\7z\7zFM.exe`, CommandLine: `7zFM.exe "` + bad + `"`}}, f)
	s := Tell(a, `C:\7z\7zFM.exe`, "windows")
	if strings.ContainsAny(s.Archive, "\u202E\x07") || strings.ContainsAny(s.Sentence(time.UTC), "\u202E\x07") {
		t.Fatalf("%q", s.Archive)
	}
}

func TestZipListsHostile(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("PK\x05\x06"), bytes.Repeat([]byte("PK\x05\x06"), 100), append(bytes.Repeat([]byte{0}, 100), 'P', 'K', 5, 6, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)} {
		if ZipLists(bytes.NewReader(b), int64(len(b)), "a", 1) {
			t.Fatal("broken zip listed a file")
		}
	}
	// A list that says it's bigger than the file.
	z := mkzip(t, map[string]int{"a": 1})
	z[len(z)-22+12] = 0xff
	if ZipLists(bytes.NewReader(z), int64(len(z)), "a", 1) {
		t.Fatal("lying list read")
	}
	good := mkzip(t, map[string]int{`dir\A.EXE`: 5})
	if !ZipLists(bytes.NewReader(good), int64(len(good)), "a.exe", 5) {
		t.Fatal("name match ignores case and folders")
	}
}

func FuzzZipLists(f *testing.F) {
	f.Add([]byte("PK\x05\x06"), "a", int64(1))
	f.Fuzz(func(t *testing.T, b []byte, name string, size int64) {
		ZipLists(bytes.NewReader(b), int64(len(b)), name, size)
	})
}
